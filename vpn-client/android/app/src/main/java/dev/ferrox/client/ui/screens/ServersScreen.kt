package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Tab
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState

private val serverTabs = listOf("profiles", "subscriptions", "lanes")

@Composable
fun ServersScreen(client: FerroxClient, state: AppState) {
    var selected by rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        PrimaryTabRow(
            selectedTabIndex = selected.coerceIn(0, serverTabs.lastIndex),
            modifier = Modifier.fillMaxWidth(),
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
        ) {
            serverTabs.forEachIndexed { index, key ->
                Tab(
                    selected = selected == index,
                    onClick = { selected = index },
                    text = { Text(I18n.t(state.settings.language, key)) },
                )
            }
        }
        Box(Modifier.weight(1f)) {
            when (selected) {
                0 -> ProfilesScreen(client, state)
                1 -> SubscriptionsScreen(client, state)
                else -> LanesScreen(client, state)
            }
        }
    }
}
