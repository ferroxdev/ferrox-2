package dev.ferrox.client.ui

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
import androidx.compose.material.icons.filled.AltRoute
import androidx.compose.material.icons.filled.Article
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.collect
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.components.ConnectionBadge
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

private data class Route(val route: String, val key: String, val icon: ImageVector)

private val routes = listOf(
    Route("home", "home", Icons.Filled.Home),
    Route("profiles", "profiles", Icons.Filled.List),
    Route("subscriptions", "subscriptions", Icons.Filled.Cloud),
    Route("traffic", "traffic", Icons.Filled.BarChart),
    Route("routing", "routing", Icons.Filled.AltRoute),
    Route("dns", "dns", Icons.Filled.Dns),
    Route("logs", "logs", Icons.Filled.Article),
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
                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = { Text(title) },
                            actions = {
                                ConnectionBadge(
                                    connection = state.connection,
                                    language = state.settings.language,
                                    modifier = Modifier.padding(end = 12.dp),
                                )
                            },
                        )
                    },
                    bottomBar = {
                        NavigationBar {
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

@Composable
private fun MoreScreen(state: AppState, onNavigate: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        secondaryRoutes.forEach { route ->
            val item = routes.first { it.route == route }
            Row(
                modifier = Modifier.fillMaxWidth()
                    .clickable { onNavigate(item.route) }
                    .padding(vertical = 14.dp, horizontal = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    item.icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    I18n.t(state.settings.language, item.key),
                    modifier = Modifier.weight(1f).padding(start = 16.dp),
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    "›",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.titleLarge,
                )
            }
        }
    }
}
