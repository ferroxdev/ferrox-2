package dev.ferrox.client.ui.screens

import dev.ferrox.client.ui.copySensitive

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.bestEffort
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.data.ImportHint
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.LogEntry
import dev.ferrox.client.model.LogLevel
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.Settings
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.components.ChoiceChip
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.SearchField
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.ToggleRow
import dev.ferrox.client.ui.components.passwordVisualTransformation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class AppEntry(val packageName: String, val label: String)

private enum class BackupExport { CLIPBOARD, SHARE, FILE }
private const val MAX_BACKUP_BYTES = 16 * 1024 * 1024

/// Pure port-validation for the local-proxy listeners (socks/http/mixed + engine): at least one listener, each enabled port in 1..65535, all distinct, engine port clear of them. Hoisted out of the composable so JVM tests can pin the mixed rules.
internal fun settingsPortsValid(value: Settings): Boolean {
    val socksOk = !value.localSocksEnabled || value.localSocksPort in 1..65535
    val httpOk = !value.localHttpEnabled || value.localHttpPort in 1..65535
    val mixedOk = !value.localMixedEnabled || value.localMixedPort in 1..65535
    val listeners = value.localSocksEnabled || value.localHttpEnabled || value.localMixedEnabled
    val enabledPorts = listOfNotNull(
        value.localSocksPort.takeIf { value.localSocksEnabled },
        value.localHttpPort.takeIf { value.localHttpEnabled },
        value.localMixedPort.takeIf { value.localMixedEnabled },
    )
    val distinct = enabledPorts.size == enabledPorts.toSet().size
    val engineClear = value.engineSocksPort in 0..65535 &&
        (value.engineSocksPort == 0 || value.engineSocksPort !in enabledPorts)
    return socksOk && httpOk && mixedOk && listeners && distinct && engineClear
}

@Composable
fun SettingsScreen(client: FerroxClient) {
    val state by client.coreState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val ioScope = rememberCoroutineScope()
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var draft by remember(state.settings) { mutableStateOf(state.settings) }
    var persisted by remember(state.settings) { mutableStateOf(state.settings) }
    var excludeText by remember(state.settings.tunExclude) {
        mutableStateOf(state.settings.tunExclude.joinToString(", "))
    }
    var showApps by remember { mutableStateOf(false) }
    var showFoxy by remember { mutableStateOf(false) }
    var showRawConfig by remember { mutableStateOf(false) }
    var pendingExport by remember { mutableStateOf<BackupExport?>(null) }
    var pendingRestore by remember { mutableStateOf<String?>(null) }
    val connected = state.connection.isConnected || state.connection.isBusy

    fun portsValid(value: Settings): Boolean = settingsPortsValid(value)

    fun authValid(value: Settings): Boolean =
        !value.allowLan || (value.proxyUsername.isNotBlank() && value.proxyPassword.isNotEmpty())

    fun persist(next: Settings) {
        draft = next
        if (portsValid(next) && authValid(next)) {
            client.updateSettings(next)
            persisted = next
        }
    }

    LaunchedEffect(draft) {
        if (draft == persisted) return@LaunchedEffect
        delay(500)
        if (portsValid(draft) && authValid(draft)) {
            client.updateSettings(draft)
            persisted = draft
        }
    }
    val version = remember {
        runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull().orEmpty()
    }
    val exportBackupFile = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null) {
            ioScope.launch {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val text = client.exportBackup()
                        context.contentResolver.openOutputStream(uri)?.use {
                            it.write(text.toByteArray())
                        } ?: error(t("destination_error"))
                    }
                }
                Toast.makeText(
                    context,
                    result.exceptionOrNull()?.message ?: t("backup_exported"),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }
    val importBackupFile = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            ioScope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use {
                            readLimited(it, MAX_BACKUP_BYTES, t)
                        }
                    }.getOrNull()
                }
                if (text.isNullOrBlank()) {
                    Toast.makeText(context, t("backup_unreadable"), Toast.LENGTH_SHORT).show()
                } else {
                    pendingRestore = text
                }
            }
        }
    }
    var vpnGranted by remember { mutableStateOf(VpnService.prepare(context) == null) }
    fun batteryExempt(): Boolean =
        context.getSystemService(android.os.PowerManager::class.java)
            ?.isIgnoringBatteryOptimizations(context.packageName) == true
    fun notificationsGranted(): Boolean =
        android.os.Build.VERSION.SDK_INT < 33 ||
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
    var batteryIgnored by remember { mutableStateOf(batteryExempt()) }
    var notifGranted by remember { mutableStateOf(notificationsGranted()) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                vpnGranted = VpnService.prepare(context) == null
                batteryIgnored = batteryExempt()
                notifGranted = notificationsGranted()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val vpnPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        vpnGranted = VpnService.prepare(context) == null
    }
    val notificationPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { notifGranted = notificationsGranted() }
    val exportProfilesFile = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null) {
            ioScope.launch {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val text = client.exportProfiles()
                        context.contentResolver.openOutputStream(uri)?.use {
                            it.write(text.toByteArray())
                        } ?: error(t("destination_error"))
                    }
                }
                Toast.makeText(
                    context,
                    result.exceptionOrNull()?.message ?: t("profiles_exported"),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            t("changes_apply"),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SectionCard(title = t("appearance")) {
            DropdownField(
                label = t("language"),
                value = draft.language,
                options = Language.ALL.map { it.label to it },
                onSelect = { language -> persist(draft.copy(language = language)) },
            )
            DropdownField(
                label = t("theme"),
                value = draft.theme,
                options = listOf(
                    t("system") to Theme.SYSTEM,
                    t("light") to Theme.LIGHT,
                    t("dark") to Theme.DARK,
                ),
                onSelect = { theme -> persist(draft.copy(theme = theme)) },
            )
        }

        SectionCard(title = t("connection")) {
            val wantsTun = draft.tun || draft.mode == ProxyMode.TUN
            Text(
                t("mode"),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ChoiceChip(
                    t("local_proxy"),
                    !wantsTun,
                    { persist(draft.copy(tun = false, mode = ProxyMode.SYSTEM)) },
                    Modifier.weight(1f),
                    !connected,
                )
                ChoiceChip(
                    t("tun_mode"),
                    wantsTun,
                    { persist(draft.copy(tun = true, mode = ProxyMode.TUN)) },
                    Modifier.weight(1f),
                    !connected,
                )
            }
            ToggleRow(
                title = t("allow_lan"),
                checked = draft.allowLan,
                onCheckedChange = { persist(draft.copy(allowLan = it)) },
                enabled = !connected,
            )
            if (draft.allowLan) {
                OutlinedTextField(
                    value = draft.proxyUsername,
                    onValueChange = { draft = draft.copy(proxyUsername = it) },
                    label = { Text(t("proxy_username")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = draft.proxyPassword,
                    onValueChange = { draft = draft.copy(proxyPassword = it) },
                    label = { Text(t("proxy_password")) },
                    singleLine = true,
                    visualTransformation = passwordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                val authMissing = draft.proxyUsername.isBlank() || draft.proxyPassword.isEmpty()
                Text(
                    if (authMissing) {
                        t("lan_auth_missing")
                    } else {
                        t("lan_auth_hint")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (authMissing) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }
            ToggleRow(
                title = t("local_socks"),
                checked = draft.localSocksEnabled,
                onCheckedChange = { persist(draft.copy(localSocksEnabled = it)) },
                enabled = !connected && !(draft.localSocksEnabled && !draft.localHttpEnabled && !draft.localMixedEnabled),
            )
            ToggleRow(
                title = t("local_http"),
                checked = draft.localHttpEnabled,
                onCheckedChange = { persist(draft.copy(localHttpEnabled = it)) },
                enabled = !connected && !(draft.localHttpEnabled && !draft.localSocksEnabled && !draft.localMixedEnabled),
            )
            ToggleRow(
                title = t("local_mixed"),
                checked = draft.localMixedEnabled,
                onCheckedChange = { persist(draft.copy(localMixedEnabled = it)) },
                enabled = !connected && !(draft.localMixedEnabled && !draft.localSocksEnabled && !draft.localHttpEnabled),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = draft.localSocksPort.toString(),
                    onValueChange = { value ->
                        draft = draft.copy(localSocksPort = value.filter(Char::isDigit).toIntOrNull() ?: 0)
                    },
                    label = { Text(t("socks_port")) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    enabled = !connected && draft.localSocksEnabled,
                )
                OutlinedTextField(
                    value = draft.localHttpPort.toString(),
                    onValueChange = { value ->
                        draft = draft.copy(localHttpPort = value.filter(Char::isDigit).toIntOrNull() ?: 0)
                    },
                    label = { Text(t("http_port")) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    enabled = !connected && draft.localHttpEnabled,
                )
                OutlinedTextField(
                    value = draft.localMixedPort.toString(),
                    onValueChange = { value ->
                        draft = draft.copy(localMixedPort = value.filter(Char::isDigit).toIntOrNull() ?: 0)
                    },
                    label = { Text(t("mixed_port")) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    enabled = !connected && draft.localMixedEnabled,
                )
            }
            OutlinedTextField(
                value = draft.engineSocksPort.toString(),
                onValueChange = { value ->
                    draft = draft.copy(
                        engineSocksPort = value.filter(Char::isDigit).toIntOrNull() ?: 0,
                    )
                },
                label = { Text(t("engine_socks_port")) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            if (!portsValid(draft)) {
                Text(
                    t("ports_invalid_hint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            OutlinedTextField(
                value = draft.tunMtu.toString(),
                onValueChange = { value ->
                    draft = draft.copy(tunMtu = value.filter(Char::isDigit).toIntOrNull() ?: 1500)
                },
                label = { Text(t("tun_mtu")) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            ToggleRow(
                title = "IPv6",
                checked = draft.tunIpv6,
                onCheckedChange = { persist(draft.copy(tunIpv6 = it)) },
                subtitle = t("ipv6_hint"),
                enabled = !connected,
            )
            OutlinedTextField(
                value = excludeText,
                onValueChange = { value ->
                    excludeText = value
                    draft = draft.copy(tunExclude = splitList(value))
                },
                label = { Text(t("excluded_routes")) },
                placeholder = { Text("192.168.0.0/16, 10.0.0.0/8") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            Text(
                t("excluded_routes_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (connected) {
                Text(
                    t("disconnect_before_ports"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        SectionCard(title = t("permissions")) {
            if (!vpnGranted) {
                Text(
                    t("vpn_permission_required"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
                OutlinedButton(
                    onClick = { VpnService.prepare(context)?.let(vpnPermission::launch) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(t("grant_vpn_permission"), textAlign = TextAlign.Center) }
            } else {
                Text(
                    t("permission_granted"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = {
                bestEffort {
                    context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                }
            }, modifier = Modifier.fillMaxWidth()) { Text(t("open_vpn_settings"), textAlign = TextAlign.Center) }
            if (!batteryIgnored) {
                Text(
                    t("battery_hint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = {
                    val request = Intent(
                        android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:${context.packageName}"),
                    )
                    runCatching { context.startActivity(request) }.onFailure {
                        bestEffort {
                            context.startActivity(
                                Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                            )
                        }
                    }
                }, modifier = Modifier.fillMaxWidth()) { Text(t("exempt_battery"), textAlign = TextAlign.Center) }
            }
            if (!notifGranted) {
                Text(
                    t("notifications_hint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = {
                    if (Build.VERSION.SDK_INT >= 33) {
                        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }, modifier = Modifier.fillMaxWidth()) { Text(t("allow_notifications"), textAlign = TextAlign.Center) }
            }
        }

        SectionCard(title = t("split_tunneling")) {
            ToggleRow(
                title = t("per_app_split"),
                checked = draft.perApp,
                onCheckedChange = { persist(draft.copy(perApp = it)) },
                subtitle = t("per_app_hint"),
                enabled = !connected,
            )
            DropdownField(
                label = t("mode"),
                value = draft.perAppMode,
                options = listOf(t("exclude_apps") to "exclude", t("include_apps") to "include"),
                onSelect = { persist(draft.copy(perAppMode = it)) },
                enabled = draft.perApp && !connected,
            )
            OutlinedButton(
                onClick = { showApps = true },
                enabled = draft.perApp && !connected,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(t("choose_apps"), textAlign = TextAlign.Center) }
            Text(
                "${draft.perAppPackages.size} " + t("selected_count"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        SectionCard(title = t("automation")) {
            ToggleRow(
                title = t("auto_connect"),
                checked = draft.autoConnect,
                onCheckedChange = { persist(draft.copy(autoConnect = it)) },
                subtitle = t("autostart_hint"),
            )
            ToggleRow(
                title = t("auto_reconnect_label"),
                checked = draft.autoReconnect,
                onCheckedChange = { persist(draft.copy(autoReconnect = it)) },
            )
            ToggleRow(
                title = t("disable_failed_profiles"),
                checked = draft.autoDisableFailed,
                onCheckedChange = { persist(draft.copy(autoDisableFailed = it)) },
                subtitle = t("disable_failed_hint"),
            )
            OutlinedTextField(
                value = draft.autoUpdateMinutes.toString(),
                onValueChange = { value ->
                    draft = draft.copy(autoUpdateMinutes = value.filter(Char::isDigit).toIntOrNull() ?: 0)
                },
                label = { Text("${t("auto_update")} (${t("minutes")})") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        SectionCard(title = t("engine")) {
            OutlinedTextField(
                value = draft.enginePath.orEmpty(),
                onValueChange = { draft = draft.copy(enginePath = it.ifBlank { null }) },
                label = { Text(t("engine_path")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(onClick = { showRawConfig = true }) {
                Text(t("raw_config_editor"))
            }
            DropdownField(
                label = t("log_level"),
                value = draft.logLevel,
                options = LogLevel.entries.map { it.label to it },
                onSelect = { persist(draft.copy(logLevel = it)) },
            )
        }

        SectionCard(title = t("network")) {
            OutlinedTextField(
                value = draft.latencyUrl,
                onValueChange = { draft = draft.copy(latencyUrl = it) },
                label = { Text(t("latency_url")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = draft.updateUrl,
                onValueChange = { draft = draft.copy(updateUrl = it) },
                label = { Text(t("update_url")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(onClick = { client.checkUpdate() }) {
                Text(t("update_check"))
            }
            state.update?.let { update ->
                Text(
                    "${t("update_status")} ${update.current} · ${t("update_latest")} ${update.latest}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (update.url.startsWith("http://", true) || update.url.startsWith("https://", true)) {
                    TextButton(onClick = {
                        bestEffort {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(update.url)))
                        }
                    }) { Text(t("open_release_page")) }
                }
            }
        }

        SectionCard(title = "Foxy") {
            Text(
                if (state.foxyEmail.isBlank()) t("not_signed_in") else state.foxyEmail,
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { showFoxy = true },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                ) {
                    Text(
                        if (state.foxyEmail.isBlank()) t("sign_in") else t("update"),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (state.foxyEmail.isNotBlank()) {
                    TextButton(
                        onClick = { client.foxyLogout() },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                    ) {
                        Text(
                            t("sign_out"),
                            textAlign = TextAlign.Center,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        SectionCard(title = t("security")) {
            ToggleRow(
                title = t("biometric_lock"),
                checked = draft.biometricLock,
                onCheckedChange = { persist(draft.copy(biometricLock = it)) },
                subtitle = t("biometric_hint"),
            )
        }

        SectionCard(title = t("backup")) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { pendingExport = BackupExport.CLIPBOARD },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                ) {
                    Text(
                        t("export"),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedButton(
                    onClick = {
                        val text = readClipboard(context)
                        if (text.isBlank()) {
                            Toast.makeText(context, t("clipboard_empty"), Toast.LENGTH_SHORT).show()
                        } else {
                            pendingRestore = text
                        }
                    },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                ) {
                    Text(
                        t("restore"),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            OutlinedButton(
                onClick = { pendingExport = BackupExport.SHARE },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(t("share_backup"), textAlign = TextAlign.Center) }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { pendingExport = BackupExport.FILE },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                ) {
                    Text(
                        t("export_file"),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedButton(
                    onClick = { importBackupFile.launch(arrayOf("*/*")) },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                ) {
                    Text(
                        t("restore_file"),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            OutlinedButton(
                onClick = { exportProfilesFile.launch("ferrox-profiles.txt") },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(t("export_profiles"), textAlign = TextAlign.Center) }
        }

        SectionCard(title = t("diagnostics")) {
            OutlinedButton(onClick = {
                copySensitive(context, "Ferrox diagnostics", diagnostics(state, client.state.value.logs, version))
                Toast.makeText(context, t("diagnostics_copied"), Toast.LENGTH_SHORT).show()
            }, modifier = Modifier.fillMaxWidth()) { Text(t("copy_diagnostics"), textAlign = TextAlign.Center) }
            Text(
                t("diagnostics_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        SectionCard(title = t("about")) {
            Text("Ferrox for Android", fontWeight = FontWeight.SemiBold)
            Text(
                "${t("version")} $version",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    if (showApps) {
        AppPickerDialog(
            language = language,
            selected = draft.perAppPackages.toSet(),
            onDismiss = { showApps = false },
            onSave = { selected ->
                val installed = selected.filter { pkg ->
                    runCatching {
                        context.packageManager.getPackageInfo(pkg, 0)
                        true
                    }.getOrDefault(false)
                }
                persist(draft.copy(perApp = true, perAppPackages = installed.toList()))
                showApps = false
            },
        )
    }
    pendingExport?.let { kind ->
        AlertDialog(
            onDismissRequest = { pendingExport = null },
            title = { Text(t("export_backup")) },
            text = { Text(t("backup_warning")) },
            confirmButton = {
                TextButton(onClick = {
                    pendingExport = null
                    when (kind) {
                        BackupExport.CLIPBOARD -> {
                            copySensitive(context, "Ferrox backup", client.exportBackup())
                            Toast.makeText(context, t("backup_copied"), Toast.LENGTH_SHORT).show()
                        }
                        BackupExport.SHARE -> {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, client.exportBackup())
                            }
                            context.startActivity(Intent.createChooser(send, t("share_backup")))
                        }
                        BackupExport.FILE -> exportBackupFile.launch("ferrox-backup.json")
                    }
                }) { Text(t("continue_")) }
            },
            dismissButton = {
                TextButton(onClick = { pendingExport = null }) { Text(t("cancel")) }
            },
        )
    }
    pendingRestore?.let { text ->
        AlertDialog(
            onDismissRequest = { pendingRestore = null },
            title = { Text(t("restore_backup")) },
            text = {
                Text(
                    t("restore_confirm"),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingRestore = null
                    client.restoreBackup(text)
                }) { Text(t("restore")) }
            },
            dismissButton = {
                TextButton(onClick = { pendingRestore = null }) { Text(t("cancel")) }
            },
        )
    }
    if (showRawConfig) {
        RawConfigDialog(
            language = language,
            valid = state.configValid,
            onValidate = client::validateConfig,
            onClearValidate = client::clearConfigValid,
            onImport = { text, hint ->
                client.importFromText(text, hint)
                showRawConfig = false
            },
            onDismiss = { showRawConfig = false },
        )
    }
    if (showFoxy) {
        FoxyDialog(
            language = language,
            currentEmail = state.foxyEmail,
            onDismiss = { showFoxy = false },
            onSave = { email, password ->
                client.foxyLogin(email, password)
                showFoxy = false
            },
            onConnect = { email, password ->
                client.foxyLogin(email, password, connect = true)
                showFoxy = false
            },
        )
    }
}

@Composable
private fun RawConfigDialog(
    language: Language,
    valid: dev.ferrox.client.model.ConfigValid?,
    onValidate: (String) -> Unit,
    onClearValidate: () -> Unit,
    onImport: (String, ImportHint) -> Unit,
    onDismiss: () -> Unit,
) {
    var text by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf(ImportHint.AUTO) }
    val t: (String) -> String = { I18n.t(language, it) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("raw_config_editor")) },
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
                    label = { Text(t("import_hint_json")) },
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 12,
                )
                DropdownField(
                    label = "Format",
                    value = hint,
                    options = listOf(
                        "Auto" to ImportHint.AUTO,
                        "Share link" to ImportHint.LINK,
                        "Clash" to ImportHint.CLASH,
                        "sing-box" to ImportHint.SINGBOX,
                        "Xray" to ImportHint.XRAY,
                        "WireGuard" to ImportHint.WIREGUARD,
                    ),
                    onSelect = { hint = it },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(onClick = { onValidate(text) }, enabled = text.isNotBlank()) {
                        Text(t("validate"))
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
            ) { Text(t("import")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(t("cancel")) }
        },
    )
}

@Composable
private fun AppPickerDialog(
    language: Language,
    selected: Set<String>,
    onDismiss: () -> Unit,
    onSave: (Set<String>) -> Unit,
) {
    val context = LocalContext.current
    val t: (String) -> String = { I18n.t(language, it) }
    val apps = remember {
        val manager = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        manager.queryIntentActivities(intent, 0)
            .mapNotNull { it.activityInfo?.applicationInfo }
            .distinctBy { it.packageName }
            .filter { it.packageName != context.packageName }
            .map { AppEntry(it.packageName, manager.getApplicationLabel(it).toString()) }
            .sortedBy { it.label.lowercase() }
    }
    var query by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf(selected) }
    val filtered = apps.filter {
        query.isBlank() ||
            it.label.contains(query, ignoreCase = true) ||
            it.packageName.contains(query, ignoreCase = true)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("split_tunneling_apps")) },
        text = {
            Column(Modifier.height(420.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SearchField(query, { query = it }, t("search_apps"))
                LazyColumn(Modifier.weight(1f)) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = app.packageName in picked
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable {
                                picked = if (checked) {
                                    picked - app.packageName
                                } else {
                                    picked + app.packageName
                                }
                            },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { value ->
                                    picked = if (value) {
                                        picked + app.packageName
                                    } else {
                                        picked - app.packageName
                                    }
                                },
                            )
                            Column(Modifier.weight(1f)) {
                                Text(
                                    app.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    app.packageName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(picked) }) { Text(t("save")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(t("cancel")) }
        },
    )
}

@Composable
private fun FoxyDialog(
    language: Language,
    currentEmail: String,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
    onConnect: (String, String) -> Unit,
) {
    var email by remember { mutableStateOf(currentEmail) }
    var password by remember { mutableStateOf("") }
    val t: (String) -> String = { I18n.t(language, it) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("foxy_account")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = email,
                    onValueChange = { email = it },
                    label = { Text(t("email")) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(t("password")) },
                    singleLine = true,
                    visualTransformation = passwordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(
                    onClick = { onConnect(email.trim(), password) },
                    enabled = email.isNotBlank() && password.isNotBlank(),
                ) { Text(t("connect")) }
                TextButton(
                    onClick = { onSave(email.trim(), password) },
                    enabled = email.isNotBlank() && password.isNotBlank(),
                ) { Text(t("save")) }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(t("cancel")) }
        },
    )
}

private fun diagnostics(state: AppState, logs: List<LogEntry>, version: String): String = buildString {
    appendLine("Ferrox Android $version")
    appendLine("state: ${state.connection.label}")
    appendLine("mode: ${state.settings.mode}")
    appendLine("tun: ${state.settings.tun}")
    appendLine("lane: ${state.settings.lane.kind} ${state.settings.lane.region}".trim())
    appendLine("profiles: ${state.profiles.size}")
    appendLine("subscriptions: ${state.subscriptions.size}")
    appendLine("engine: ${state.settings.enginePath ?: "bundled"}")
    appendLine("engine pid: ${state.enginePid}")
    appendLine("socks: ${state.socksPort} http: ${state.httpPort}")
    val notable = logs.filter { it.level == LogLevel.WARN || it.level == LogLevel.ERROR }
    if (notable.isNotEmpty()) {
        appendLine("recent warnings:")
        notable.takeLast(12).forEach { appendLine("${it.level.name} ${it.message}") }
    }
}

private fun splitList(value: String): List<String> =
    value.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.distinct()

private fun readLimited(reader: java.io.Reader, limit: Int, t: (String) -> String): String {
    val output = StringBuilder()
    val buffer = CharArray(8192)
    while (true) {
        val read = reader.read(buffer)
        if (read < 0) break
        if (output.length + read > limit) error(t("backup_too_large"))
        output.append(buffer, 0, read)
    }
    return output.toString()
}

private fun readClipboard(context: Context): String {
    val clipboard = context.getSystemService(android.content.ClipboardManager::class.java) ?: return ""
    return clipboard.primaryClip
        ?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)
        ?.coerceToText(context)
        ?.toString()
        .orEmpty()
}
