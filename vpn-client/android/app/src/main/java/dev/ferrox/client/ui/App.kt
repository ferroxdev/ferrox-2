package dev.ferrox.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.screens.DnsScreen
import dev.ferrox.client.ui.screens.HomeScreen
import dev.ferrox.client.ui.screens.LanesScreen
import dev.ferrox.client.ui.screens.LogsScreen
import dev.ferrox.client.ui.screens.ProfilesScreen
import dev.ferrox.client.ui.screens.RoutingScreen
import dev.ferrox.client.ui.screens.SettingsScreen
import dev.ferrox.client.ui.screens.SubscriptionsScreen
import dev.ferrox.client.ui.screens.TrafficScreen
import dev.ferrox.client.ui.theme.FerroxTheme
import kotlinx.coroutines.flow.collect

private data class Route(val route: String, val key: String, val icon: ImageVector)

private val routes = listOf(
    Route("home", "home", Icons.Filled.Home),
    Route("profiles", "profiles", Icons.AutoMirrored.Filled.List),
    Route("subscriptions", "subscriptions", Icons.Filled.Cloud),
    Route("traffic", "traffic", Icons.Filled.BarChart),
    Route("routing", "routing", Icons.AutoMirrored.Filled.AltRoute),
    Route("dns", "dns", Icons.Filled.Dns),
    Route("logs", "logs", Icons.AutoMirrored.Filled.Article),
    Route("settings", "settings", Icons.Filled.Settings),
    Route("lanes", "lanes", Icons.Filled.Hub),
    Route("more", "more", Icons.Filled.Menu),
)

private val barRoutes = listOf("home", "profiles", "lanes", "more", "settings")

private val secondaryRoutes = listOf("subscriptions", "traffic", "routing", "dns", "logs")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FerroxApp(client: FerroxClient) {
    val state by client.state.collectAsStateWithLifecycle()
    val dark = when (state.settings.theme) {
        Theme.LIGHT -> false
        Theme.DARK -> true
        Theme.SYSTEM -> isSystemInDarkTheme()
    }
    FerroxTheme(dark) {
        CompositionLocalProvider(
            LocalLayoutDirection provides if (state.settings.language.rightToLeft) {
                LayoutDirection.Rtl
            } else {
                LayoutDirection.Ltr
            },
        ) {
            if (!state.ready) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            } else {
                val nav = rememberNavController()
                val snackbar = remember { SnackbarHostState() }
                LaunchedEffect(Unit) {
                    client.toasts.collect { snackbar.showSnackbar(it.message) }
                }
                val entry by nav.currentBackStackEntryAsState()
                val current = entry?.destination?.route ?: "home"
                val title = routes.firstOrNull { it.route == current }
                    ?.key
                    ?.let { I18n.t(state.settings.language, it) }
                    ?: "Ferrox"
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(
                            Brush.verticalGradient(
                                listOf(
                                    MaterialTheme.colorScheme.background,
                                    MaterialTheme.colorScheme.surface,
                                ),
                            ),
                        ),
                ) {
                    Scaffold(
                        containerColor = Color.Transparent,
                        topBar = {
                            TopAppBar(
                                title = { Text(title) },
                                colors = TopAppBarDefaults.topAppBarColors(
                                    containerColor = Color.Transparent,
                                ),
                            )
                        },
                        bottomBar = {
                            NavigationBar(
                                containerColor = MaterialTheme.colorScheme.surface,
                                tonalElevation = 0.dp,
                            ) {
                                barRoutes.forEach { route ->
                                    val item = routes.first { it.route == route }
                                    NavigationBarItem(
                                        selected = current == item.route ||
                                            (item.route == "more" && current in secondaryRoutes),
                                        onClick = {
                                            nav.navigate(item.route) {
                                                popUpTo(nav.graph.startDestinationId) { saveState = true }
                                                launchSingleTop = true
                                                restoreState = item.route != "home"
                                            }
                                        },
                                        icon = { Icon(item.icon, contentDescription = null) },
                                        label = { Text(I18n.t(state.settings.language, item.key)) },
                                        alwaysShowLabel = false,
                                    )
                                }
                            }
                        },
                        snackbarHost = { SnackbarHost(snackbar) },
                    ) { padding ->
                        NavHost(
                            navController = nav,
                            startDestination = "home",
                            modifier = Modifier.padding(padding),
                        ) {
                            composable("home") {
                                HomeScreen(
                                    client = client,
                                    state = state,
                                    onNavigate = { target ->
                                        nav.navigate(target) { launchSingleTop = true }
                                    },
                                )
                            }
                            composable("profiles") { ProfilesScreen(client, state) }
                            composable("subscriptions") { SubscriptionsScreen(client, state) }
                            composable("traffic") { TrafficScreen(client, state) }
                            composable("routing") { RoutingScreen(client, state) }
                            composable("dns") { DnsScreen(client, state) }
                            composable("logs") {
                                LogsScreen(
                                    client = client,
                                    state = state,
                                    onHome = {
                                        nav.navigate("home") {
                                            popUpTo(nav.graph.startDestinationId)
                                            launchSingleTop = true
                                        }
                                    },
                                )
                            }
                            composable("settings") { SettingsScreen(client, state) }
                            composable("lanes") { LanesScreen(client, state) }
                            composable("more") {
                                MoreScreen(
                                    state = state,
                                    onNavigate = { target ->
                                        nav.navigate(target) { launchSingleTop = true }
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MoreScreen(state: AppState, onNavigate: (String) -> Unit) {
    val language = state.settings.language
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        SectionCard(title = I18n.t(language, "more")) {
            secondaryRoutes.forEachIndexed { index, route ->
                val item = routes.first { it.route == route }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onNavigate(item.route) }
                        .padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Icon(
                        item.icon,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        I18n.t(language, item.key),
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    Icon(
                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (index != secondaryRoutes.lastIndex) {
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                    )
                }
            }
        }
    }
}
