package dev.ferrox.client.ui

import android.app.Activity
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.components.FerroxMark
import dev.ferrox.client.ui.components.PulseStatusPill
import dev.ferrox.client.ui.screens.DnsScreen
import dev.ferrox.client.ui.screens.HomeScreen
import dev.ferrox.client.ui.screens.LogsScreen
import dev.ferrox.client.ui.screens.RoutingScreen
import dev.ferrox.client.ui.screens.ServersScreen
import dev.ferrox.client.ui.screens.SettingsScreen
import dev.ferrox.client.ui.screens.ToolsScreen
import dev.ferrox.client.ui.screens.TrafficScreen
import dev.ferrox.client.ui.theme.FerroxTheme
import dev.ferrox.client.ui.theme.LocalFerroxColors

private data class Destination(
    val route: String,
    val key: String,
    val icon: ImageVector,
    val children: Set<String> = emptySet(),
)

private val destinations = listOf(
    Destination("home", "home", Icons.Filled.Home),
    Destination("servers", "servers", Icons.AutoMirrored.Filled.List, setOf("servers")),
    Destination("traffic", "traffic", Icons.Filled.BarChart),
    Destination("tools", "tools", Icons.Filled.Menu, setOf("tools", "routing", "dns", "logs")),
    Destination("settings", "settings", Icons.Filled.Settings),
)

@Composable
fun FerroxApp(client: FerroxClient) {
    val state by client.coreState.collectAsStateWithLifecycle()
    val settings by remember { derivedStateOf { state.settings } }
    val connection by remember { derivedStateOf { state.connection } }
    val ready by remember { derivedStateOf { state.ready } }
    val dark = when (settings.theme) {
        Theme.LIGHT -> false
        Theme.DARK -> true
        Theme.SYSTEM -> isSystemInDarkTheme()
    }
    FerroxTheme(dark) {
        val view = LocalView.current
        LaunchedEffect(dark) {
            val window = (view.context as? Activity)?.window ?: return@LaunchedEffect
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !dark
                isAppearanceLightNavigationBars = !dark
            }
        }
        CompositionLocalProvider(
            LocalLayoutDirection provides if (settings.language.rightToLeft) {
                LayoutDirection.Rtl
            } else {
                LayoutDirection.Ltr
            },
        ) {
            if (!ready) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                return@CompositionLocalProvider
            }
            val nav = rememberNavController()
            val snackbar = remember { SnackbarHostState() }
            var serversTab by rememberSaveable { mutableIntStateOf(0) }
            LaunchedEffect(Unit) {
                client.toasts.collect { snackbar.showSnackbar(it.message) }
            }
            val entry by nav.currentBackStackEntryAsState()
            val current = entry?.destination?.route ?: "home"
            val title = destinationFor(current)?.let { I18n.t(settings.language, it.key) }
                ?: I18n.t(settings.language, "app")
            val go: (String) -> Unit = { target ->
                if (current != target) {
                    nav.navigate(target) {
                        popUpTo(nav.graph.startDestinationId) { saveState = true }
                        launchSingleTop = true
                        restoreState = true
                    }
                }
            }
            val openProfiles: () -> Unit = {
                serversTab = 0
                go("servers")
            }
            val rtl = settings.language.rightToLeft
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val wide = maxWidth >= 840.dp && maxHeight >= 560.dp
                Row(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
                    if (wide) {
                        FerroxRail(
                            current = current,
                            language = settings.language,
                            onNavigate = go,
                        )
                        VerticalHairline()
                    }
                    Scaffold(
                        modifier = Modifier.weight(1f),
                        containerColor = Color.Transparent,
                        contentColor = MaterialTheme.colorScheme.onBackground,
                        contentWindowInsets = WindowInsets(0, 0, 0, 0),
                        topBar = {
                            FerroxTopBar(
                                title = if (current == "home") I18n.t(settings.language, "app") else title,
                                subtitle = if (current == "home") I18n.t(settings.language, "connection") else null,
                                connection = connection,
                                language = settings.language,
                                compact = !wide,
                                showActions = current != "settings" && current != "logs",
                                onLogs = { go("logs") },
                                onSettings = { go("settings") },
                            )
                        },
                        bottomBar = {
                            if (!wide) {
                                FerroxBottomBar(
                                    current = current,
                                    language = settings.language,
                                    onNavigate = go,
                                )
                            }
                        },
                        snackbarHost = { SnackbarHost(snackbar) },
                    ) { padding ->
                        NavHost(
                            navController = nav,
                            startDestination = "home",
                            modifier = Modifier
                                .padding(padding)
                                .then(if (wide) Modifier.navigationBarsPadding() else Modifier),
                            enterTransition = {
                                val direction = if (rtl) -1 else 1
                                fadeIn(tween(180)) + slideInHorizontally(tween(220)) { direction * it / 18 }
                            },
                            exitTransition = { fadeOut(tween(120)) },
                            popEnterTransition = {
                                val direction = if (rtl) -1 else 1
                                fadeIn(tween(180)) + slideInHorizontally(tween(220)) { -direction * it / 18 }
                            },
                            popExitTransition = { fadeOut(tween(120)) },
                        ) {
                            composable("home") {
                                HomeScreen(client, onNavigate = go, onAddProfile = openProfiles)
                            }
                            composable("servers") {
                                ServersScreen(
                                    client = client,
                                    state = state,
                                    selectedTab = serversTab,
                                    onTabSelected = { serversTab = it },
                                )
                            }
                            composable("traffic") {
                                TrafficScreen(client)
                            }
                            composable("tools") {
                                ToolsScreen(client, state, onNavigate = go)
                            }
                            composable("routing") {
                                RoutingScreen(client, state)
                            }
                            composable("dns") {
                                DnsScreen(client, state)
                            }
                            composable("logs") {
                                LogsScreen(client)
                            }
                            composable("settings") {
                                SettingsScreen(client)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FerroxTopBar(
    title: String,
    subtitle: String?,
    connection: ConnectionState,
    language: dev.ferrox.client.model.Language,
    compact: Boolean,
    showActions: Boolean,
    onLogs: () -> Unit,
    onSettings: () -> Unit,
) {
    val ferrox = LocalFerroxColors.current
    val statusColor = when (connection) {
        is ConnectionState.Connected -> ferrox.connected
        is ConnectionState.Connecting, is ConnectionState.Disconnecting -> ferrox.warning
        is ConnectionState.Failed -> MaterialTheme.colorScheme.error
        is ConnectionState.Disconnected -> ferrox.neutral
    }
    val statusKey = when (connection) {
        is ConnectionState.Connected -> "connected"
        is ConnectionState.Connecting -> "connecting"
        is ConnectionState.Disconnecting -> "disconnecting"
        is ConnectionState.Failed -> "failed"
        is ConnectionState.Disconnected -> "disconnected"
    }
    Column(
        Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(start = if (compact) 18.dp else 30.dp, end = if (compact) 10.dp else 22.dp, top = 10.dp, bottom = 8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (compact) {
                FerroxMark(size = 30.dp)
                Spacer(Modifier.width(10.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = if (compact) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (subtitle != null) {
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            PulseStatusPill(
                label = I18n.t(language, statusKey),
                color = statusColor,
                active = connection.isConnected,
            )
            if (showActions) {
                Spacer(Modifier.width(4.dp))
                IconButton(onClick = onLogs) {
                    Icon(
                        Icons.AutoMirrored.Filled.Article,
                        contentDescription = I18n.t(language, "logs"),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (!compact) {
                    IconButton(onClick = onSettings) {
                        Icon(
                            Icons.Filled.Settings,
                            contentDescription = I18n.t(language, "settings"),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FerroxRail(
    current: String,
    language: dev.ferrox.client.model.Language,
    onNavigate: (String) -> Unit,
) {
    NavigationRail(
        modifier = Modifier.statusBarsPadding().navigationBarsPadding().width(88.dp),
        containerColor = MaterialTheme.colorScheme.surface,
        header = {
            Column(
                Modifier.padding(top = 18.dp, bottom = 22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                FerroxMark(size = 34.dp)
                Spacer(Modifier.height(8.dp))
                Text(
                    "FERROX",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
    ) {
        destinations.forEach { destination ->
            val selected = destination.route == current || current in destination.children
            NavigationRailItem(
                selected = selected,
                onClick = { onNavigate(destination.route) },
                icon = { Icon(destination.icon, contentDescription = null) },
                label = {
                    Text(
                        I18n.t(language, destination.key),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                alwaysShowLabel = true,
                colors = NavigationRailItemDefaults.colors(
                    selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                ),
            )
        }
    }
}

@Composable
private fun FerroxBottomBar(
    current: String,
    language: dev.ferrox.client.model.Language,
    onNavigate: (String) -> Unit,
) {
    val colors = LocalFerroxColors.current
    Box(
        Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 8.dp),
    ) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            border = androidx.compose.foundation.BorderStroke(0.8.dp, colors.cardBorder),
        ) {
            NavigationBar(
                containerColor = Color.Transparent,
                tonalElevation = 0.dp,
                windowInsets = WindowInsets(0, 0, 0, 0),
            ) {
                destinations.forEach { destination ->
                    val selected = destination.route == current || current in destination.children
                    NavigationBarItem(
                        selected = selected,
                        onClick = { onNavigate(destination.route) },
                        icon = { Icon(destination.icon, contentDescription = null, modifier = Modifier.size(22.dp)) },
                        label = {
                            Text(
                                I18n.t(language, destination.key),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        alwaysShowLabel = true,
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            selectedTextColor = MaterialTheme.colorScheme.onSurface,
                            indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                    )
                }
            }
        }
    }
}

@Composable
private fun VerticalHairline() {
    VerticalDivider(
        modifier = Modifier.fillMaxHeight(),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
    )
}

private fun destinationFor(route: String): Destination? =
    destinations.firstOrNull { it.route == route || route in it.children }
