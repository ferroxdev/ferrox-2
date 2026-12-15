package dev.ferrox.client.ui

import android.app.Activity
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Home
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
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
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
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Theme
import dev.ferrox.client.ui.screens.DnsScreen
import dev.ferrox.client.ui.screens.HomeScreen
import dev.ferrox.client.ui.screens.LogsScreen
import dev.ferrox.client.ui.screens.RoutingScreen
import dev.ferrox.client.ui.screens.ServersScreen
import dev.ferrox.client.ui.screens.SettingsScreen
import dev.ferrox.client.ui.screens.ToolsScreen
import dev.ferrox.client.ui.screens.TrafficScreen
import dev.ferrox.client.ui.theme.FerroxTheme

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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FerroxApp(client: FerroxClient) {
    val state by client.coreState.collectAsStateWithLifecycle()
    val dark = when (state.settings.theme) {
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
                return@CompositionLocalProvider
            }
            val nav = rememberNavController()
            val snackbar = remember { SnackbarHostState() }
            LaunchedEffect(Unit) {
                client.toasts.collect { snackbar.showSnackbar(it.message) }
            }
            val entry by nav.currentBackStackEntryAsState()
            val current = entry?.destination?.route ?: "home"
            val title = destinationFor(current)?.let { I18n.t(state.settings.language, it.key) }
                ?: I18n.t(state.settings.language, "app")
            val go: (String) -> Unit = { target ->
                nav.navigate(target) {
                    popUpTo(nav.graph.startDestinationId) { saveState = target != "home" }
                    launchSingleTop = true
                    restoreState = target != "home"
                }
            }
            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
                Scaffold(
                    containerColor = Color.Transparent,
                    contentColor = MaterialTheme.colorScheme.onBackground,
                    topBar = {
                        TopAppBar(
                            title = {
                                Text(
                                    if (current == "home") I18n.t(state.settings.language, "app") else title,
                                    style = if (current == "home") {
                                        MaterialTheme.typography.headlineSmall
                                    } else {
                                        MaterialTheme.typography.titleLarge
                                    },
                                )
                            },
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = Color.Transparent,
                                scrolledContainerColor = MaterialTheme.colorScheme.surface,
                            ),
                        )
                    },
                    bottomBar = {
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .navigationBarsPadding()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                        ) {
                            Surface(
                                shape = MaterialTheme.shapes.large,
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(
                                    0.75.dp,
                                    MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f),
                                ),
                                shadowElevation = 14.dp,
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
                                            onClick = { go(destination.route) },
                                            icon = { Icon(destination.icon, contentDescription = null) },
                                            label = { Text(I18n.t(state.settings.language, destination.key)) },
                                            alwaysShowLabel = true,
                                        )
                                    }
                                }
                            }
                        }
                    },
                    snackbarHost = { SnackbarHost(snackbar) },
                ) { padding ->
                    NavHost(
                        navController = nav,
                        startDestination = "home",
                        modifier = Modifier.padding(padding),
                        enterTransition = {
                            fadeIn(tween(160)) + slideInHorizontally(tween(220)) { it / 24 }
                        },
                        exitTransition = {
                            fadeOut(tween(110)) + slideOutHorizontally(tween(160)) { -it / 32 }
                        },
                        popEnterTransition = {
                            fadeIn(tween(160)) + slideInHorizontally(tween(220)) { -it / 24 }
                        },
                        popExitTransition = {
                            fadeOut(tween(110)) + slideOutHorizontally(tween(160)) { it / 32 }
                        },
                    ) {
                        composable("home") {
                            HomeScreen(client, onNavigate = go)
                        }
                        composable("servers") {
                            ServersScreen(client, state)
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
                            LogsScreen(client = client, onHome = { go("home") })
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

private fun destinationFor(route: String): Destination? =
    destinations.firstOrNull { it.route == route || route in it.children }
