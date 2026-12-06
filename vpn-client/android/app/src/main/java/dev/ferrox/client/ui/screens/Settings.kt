package dev.ferrox.client.ui.screens

import dev.ferrox.client.ui.copySensitive

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.data.ImportHint
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.LogLevel
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.SearchField
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.ToggleRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class AppEntry(val packageName: String, val label: String)

private enum class BackupExport { CLIPBOARD, SHARE, FILE }
private const val MAX_BACKUP_BYTES = 16 * 1024 * 1024

@Composable
fun SettingsScreen(client: FerroxClient, state: AppState) {
    val context = LocalContext.current
    val ioScope = rememberCoroutineScope()
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var draft by remember(state.settings) { mutableStateOf(state.settings) }
    var excludeText by remember(state.settings.tunExclude) {
        mutableStateOf(state.settings.tunExclude.joinToString(", "))
    }
    var showApps by remember { mutableStateOf(false) }
    var showFoxy by remember { mutableStateOf(false) }
    var showRawConfig by remember { mutableStateOf(false) }
    var pendingExport by remember { mutableStateOf<BackupExport?>(null) }
    var pendingRestore by remember { mutableStateOf<String?>(null) }
    val connected = state.connection.isConnected || state.connection.isBusy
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
                        } ?: error("Cannot open the destination")
                    }
                }
                Toast.makeText(
                    context,
                    result.exceptionOrNull()?.message ?: "Backup exported",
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
                            readLimited(it, MAX_BACKUP_BYTES)
                        }
                    }.getOrNull()
                }
                if (text.isNullOrBlank()) {
                    Toast.makeText(context, "Could not read the backup", Toast.LENGTH_SHORT).show()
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
        if (result.resultCode == Activity.RESULT_OK) vpnGranted = true
    }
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
                        } ?: error("Cannot open the destination")
                    }
                }
                Toast.makeText(
                    context,
                    result.exceptionOrNull()?.message ?: "Profiles exported",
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
        SectionCard(title = "Appearance") {
            DropdownField(
                label = t("language"),
                value = draft.language,
                options = Language.ALL.map { it.label to it },
                onSelect = { language ->
                    draft = draft.copy(language = language)
                    client.updateSettings(state.settings.copy(language = language))
                },
            )
            DropdownField(
                label = t("theme"),
                value = draft.theme,
                options = listOf(
                    t("system") to Theme.SYSTEM,
                    t("light") to Theme.LIGHT,
                    t("dark") to Theme.DARK,
                ),
                onSelect = { theme ->
                    draft = draft.copy(theme = theme)
                    client.updateSettings(state.settings.copy(theme = theme))
                },
            )
        }

        SectionCard(title = t("connection")) {
            DropdownField(
                label = t("mode"),
                value = draft.mode,
                options = listOf(
                    "System (local proxy)" to ProxyMode.SYSTEM,
                    "TUN" to ProxyMode.TUN,
                ),
                onSelect = {
                    draft = draft.copy(mode = it, tun = it == ProxyMode.TUN)
                },
                enabled = !connected,
            )
            ToggleRow(
                title = t("tun_mode"),
                checked = draft.tun || draft.mode == ProxyMode.TUN,
                onCheckedChange = { checked ->
                    draft = draft.copy(
                        tun = checked,
                        mode = if (checked) ProxyMode.TUN else ProxyMode.SYSTEM,
                    )
                },
                enabled = !connected,
            )
            ToggleRow(
                title = t("allow_lan"),
                checked = draft.allowLan,
                onCheckedChange = { draft = draft.copy(allowLan = it) },
                enabled = !connected,
            )
            if (draft.allowLan) {
                OutlinedTextField(
                    value = draft.proxyUsername,
                    onValueChange = { draft = draft.copy(proxyUsername = it) },
                    label = { Text("Proxy username") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = draft.proxyPassword,
                    onValueChange = { draft = draft.copy(proxyPassword = it) },
                    label = { Text("Proxy password") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                val authMissing = draft.proxyUsername.isBlank() || draft.proxyPassword.isEmpty()
                Text(
                    if (authMissing) {
                        "Set both the proxy username and password."
                    } else {
                        "Devices on your network must sign in to the local proxy."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (authMissing) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }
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
                    enabled = !connected,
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
                    enabled = !connected,
                )
            }
            OutlinedTextField(
                value = draft.engineSocksPort.toString(),
                onValueChange = { value ->
                    draft = draft.copy(
                        engineSocksPort = value.filter(Char::isDigit).toIntOrNull() ?: 0,
                    )
                },
                label = { Text("Engine SOCKS port (0 = auto)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            OutlinedTextField(
                value = draft.tunMtu.toString(),
                onValueChange = { value ->
                    draft = draft.copy(tunMtu = value.filter(Char::isDigit).toIntOrNull() ?: 1500)
                },
                label = { Text("TUN MTU") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            ToggleRow(
                title = "IPv6",
                checked = draft.tunIpv6,
                onCheckedChange = { draft = draft.copy(tunIpv6 = it) },
                subtitle = "Carry IPv6 through the tunnel; when off, IPv6 is blocked.",
                enabled = !connected,
            )
            OutlinedTextField(
                value = excludeText,
                onValueChange = { value ->
                    excludeText = value
                    draft = draft.copy(tunExclude = splitList(value))
                },
                label = { Text("Excluded routes") },
                placeholder = { Text("192.168.0.0/16, 10.0.0.0/8") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                enabled = !connected,
            )
            Text(
                "CIDRs routed outside the tunnel.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (!vpnGranted) {
                Text(
                    "VPN permission is required for TUN mode.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
                OutlinedButton(onClick = {
                    VpnService.prepare(context)?.let(vpnPermission::launch)
                }) { Text("Grant VPN permission") }
            } else {
                Text(
                    "VPN permission granted.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = {
                runCatching {
                    context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                }
            }) { Text("Open VPN settings") }
            if (!batteryIgnored) {
                Text(
                    "Battery optimization can suspend the engine while the screen is off.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = {
                    val request = Intent(
                        android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:${context.packageName}"),
                    )
                    runCatching { context.startActivity(request) }.onFailure {
                        runCatching {
                            context.startActivity(
                                Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                            )
                        }
                    }
                }) { Text("Exempt from battery optimization") }
            }
            if (!notifGranted) {
                Text(
                    "Notifications show the tunnel status while the VPN runs.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = {
                    (context as? Activity)?.requestPermissions(
                        arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                        7,
                    )
                }) { Text("Allow notifications") }
            }
            if (connected) {
                Text(
                    "Disconnect before changing the mode or ports.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        SectionCard(title = "Automation") {
            ToggleRow(
                title = t("autostart"),
                checked = draft.autoConnect,
                onCheckedChange = { draft = draft.copy(autoConnect = it) },
                subtitle = "Start the tunnel after boot when TUN mode is on.",
            )
            ToggleRow(
                title = "Auto reconnect",
                checked = draft.autoReconnect,
                onCheckedChange = { draft = draft.copy(autoReconnect = it) },
            )
            ToggleRow(
                title = "Disable failed profiles",
                checked = draft.autoDisableFailed,
                onCheckedChange = { draft = draft.copy(autoDisableFailed = it) },
                subtitle = "When Test all gets no answer, disable that profile.",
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

        SectionCard(title = "Split tunneling") {
            ToggleRow(
                title = "Per-app split tunneling",
                checked = draft.perApp,
                onCheckedChange = { draft = draft.copy(perApp = it) },
                subtitle = "Include or exclude selected apps from the tunnel.",
                enabled = !connected,
            )
            DropdownField(
                label = t("mode"),
                value = draft.perAppMode,
                options = listOf("Exclude apps" to "exclude", "Include apps" to "include"),
                onSelect = { draft = draft.copy(perAppMode = it) },
                enabled = draft.perApp && !connected,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = { showApps = true }, enabled = draft.perApp && !connected) {
                    Text("Choose apps")
                }
                Text(
                    "  ${draft.perAppPackages.size} selected",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        SectionCard(title = "Security") {
            ToggleRow(
                title = "Biometric lock",
                checked = draft.biometricLock,
                onCheckedChange = { draft = draft.copy(biometricLock = it) },
                subtitle = "Require biometrics or the device PIN when the app opens.",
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
                Text("Raw config editor")
            }
            DropdownField(
                label = t("log_level"),
                value = draft.logLevel,
                options = LogLevel.entries.map { it.label to it },
                onSelect = { draft = draft.copy(logLevel = it) },
            )
        }

        SectionCard(title = "Network") {
            OutlinedTextField(
                value = draft.latencyUrl,
                onValueChange = { draft = draft.copy(latencyUrl = it) },
                label = { Text("Latency URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = draft.updateUrl,
                onValueChange = { draft = draft.copy(updateUrl = it) },
                label = { Text("Update URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(onClick = { client.checkUpdate() }) {
                Text(t("update_check"))
            }
            state.update?.let { update ->
                Text(
                    "Current ${update.current} · Latest ${update.latest}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (update.url.startsWith("http://", true) || update.url.startsWith("https://", true)) {
                    TextButton(onClick = {
                        runCatching {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(update.url)))
                        }
                    }) { Text("Open release page") }
                }
            }
        }

        SectionCard(title = "Foxy") {
            Text(
                if (state.foxyEmail.isBlank()) "Not signed in" else state.foxyEmail,
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { showFoxy = true }) {
                    Text(if (state.foxyEmail.isBlank()) "Sign in" else "Update")
                }
                if (state.foxyEmail.isNotBlank()) {
                    TextButton(onClick = { client.foxyLogout() }) { Text("Sign out") }
                }
            }
        }

        SectionCard(title = t("backup")) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { pendingExport = BackupExport.CLIPBOARD }) {
                    Text(t("export"))
                }
                OutlinedButton(onClick = {
                    val text = readClipboard(context)
                    if (text.isBlank()) {
                        Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                    } else {
                        pendingRestore = text
                    }
                }) { Text(t("restore")) }
            }
            OutlinedButton(onClick = { pendingExport = BackupExport.SHARE }) {
                Text("Share backup")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { pendingExport = BackupExport.FILE }) {
                    Text("Export file")
                }
                OutlinedButton(onClick = { importBackupFile.launch(arrayOf("*/*")) }) {
                    Text("Restore file")
                }
            }
            OutlinedButton(onClick = { exportProfilesFile.launch("ferrox-profiles.txt") }) {
                Text("Export profiles")
            }
        }

        SectionCard(title = "Tools") {
            OutlinedButton(onClick = { client.generateUuid() }, modifier = Modifier.fillMaxWidth()) {
                Text("New UUID")
            }
            OutlinedButton(onClick = { client.generateWgKeys() }, modifier = Modifier.fillMaxWidth()) {
                Text("New WireGuard keypair")
            }
            Text(
                "Generated with the bundled engine and copied to the clipboard.",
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
            OutlinedButton(onClick = {
                copySensitive(context, "Ferrox diagnostics", diagnostics(state, version))
                Toast.makeText(context, "Diagnostics copied", Toast.LENGTH_SHORT).show()
            }) { Text("Copy diagnostics") }
        }

        Button(
            onClick = {
                val portsValid = draft.localSocksPort in 1..65535 &&
                    draft.localHttpPort in 1..65535 &&
                    draft.localSocksPort != draft.localHttpPort &&
                    draft.engineSocksPort in 0..65535 &&
                    (draft.engineSocksPort == 0 ||
                        (draft.engineSocksPort != draft.localSocksPort &&
                            draft.engineSocksPort != draft.localHttpPort))
                val authValid = !draft.allowLan ||
                    (draft.proxyUsername.isNotBlank() && draft.proxyPassword.isNotEmpty())
                if (portsValid && authValid) {
                    client.updateSettings(draft)
                } else {
                    Toast.makeText(
                        context,
                        if (!portsValid) {
                            "Ports must be 1-65535 and must not collide"
                        } else {
                            "LAN mode requires both a proxy username and password"
                        },
                        Toast.LENGTH_SHORT,
                    ).show()
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(t("save_settings")) }
    }
    if (showApps) {
        AppPickerDialog(
            selected = draft.perAppPackages.toSet(),
            onDismiss = { showApps = false },
            onSave = { selected ->
                draft = draft.copy(perApp = true, perAppPackages = selected.toList())
                showApps = false
            },
        )
    }
    pendingExport?.let { kind ->
        AlertDialog(
            onDismissRequest = { pendingExport = null },
            title = { Text("Export backup") },
            text = { Text("The backup contains server credentials and share links. Store it somewhere safe.") },
            confirmButton = {
                TextButton(onClick = {
                    pendingExport = null
                    when (kind) {
                        BackupExport.CLIPBOARD -> {
                            copySensitive(context, "Ferrox backup", client.exportBackup())
                            Toast.makeText(context, "Backup copied", Toast.LENGTH_SHORT).show()
                        }
                        BackupExport.SHARE -> {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, client.exportBackup())
                            }
                            context.startActivity(Intent.createChooser(send, "Share backup"))
                        }
                        BackupExport.FILE -> exportBackupFile.launch("ferrox-backup.json")
                    }
                }) { Text("Continue") }
            },
            dismissButton = {
                TextButton(onClick = { pendingExport = null }) { Text(t("cancel")) }
            },
        )
    }
    pendingRestore?.let { text ->
        AlertDialog(
            onDismissRequest = { pendingRestore = null },
            title = { Text("Restore backup") },
            text = {
                Text(
                    "This replaces profiles, subscriptions, routing, DNS and settings, " +
                        "and disconnects the current VPN.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingRestore = null
                    client.restoreBackup(text)
                }) { Text("Restore") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRestore = null }) { Text(t("cancel")) }
            },
        )
    }
    if (showRawConfig) {
        RawConfigDialog(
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
    valid: dev.ferrox.client.model.ConfigValid?,
    onValidate: (String) -> Unit,
    onClearValidate: () -> Unit,
    onImport: (String, ImportHint) -> Unit,
    onDismiss: () -> Unit,
) {
    var text by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf(ImportHint.AUTO) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Raw config editor") },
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
                    label = { Text("JSON, YAML, share link, or subscription URL") },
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
                        Text("Validate")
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
            ) { Text("Import") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun AppPickerDialog(
    selected: Set<String>,
    onDismiss: () -> Unit,
    onSave: (Set<String>) -> Unit,
) {
    val context = LocalContext.current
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
        title = { Text("Split tunneling apps") },
        text = {
            Column(Modifier.height(420.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SearchField(query, { query = it }, "Search apps")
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
            TextButton(onClick = { onSave(picked) }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun FoxyDialog(
    currentEmail: String,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
    onConnect: (String, String) -> Unit,
) {
    var email by remember { mutableStateOf(currentEmail) }
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Foxy account") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = email,
                    onValueChange = { email = it },
                    label = { Text("Email") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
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
                ) { Text("Connect") }
                TextButton(
                    onClick = { onSave(email.trim(), password) },
                    enabled = email.isNotBlank() && password.isNotBlank(),
                ) { Text("Save") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

private fun diagnostics(state: AppState, version: String): String = buildString {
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
}

private fun splitList(value: String): List<String> =
    value.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.distinct()

private fun readLimited(reader: java.io.Reader, limit: Int): String {
    val output = StringBuilder()
    val buffer = CharArray(8192)
    while (true) {
        val read = reader.read(buffer)
        if (read < 0) break
        if (output.length + read > limit) error("The backup is too large")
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
