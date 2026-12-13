package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.ToggleRow
import kotlinx.coroutines.delay

@Composable
fun LanesScreen(client: FerroxClient, state: AppState) {
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var draft by remember(state.settings.lane) { mutableStateOf(state.settings.lane) }
    var persisted by remember(state.settings.lane) { mutableStateOf(state.settings.lane) }

    fun persist(next: dev.ferrox.client.model.LaneSettings) {
        draft = next
    }

    LaunchedEffect(draft) {
        if (draft == persisted) return@LaunchedEffect
        delay(400)
        client.updateLane(draft)
        persisted = draft
    }
    LaunchedEffect(draft.kind) {
        if (draft.kind.needsRegion) client.fetchLaneRegions(draft.kind)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        SectionCard(title = t("lanes")) {
            Text(
                t("lane_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            DropdownField(
                label = t("lane"),
                value = draft.kind,
                options = LaneKind.ALL.map { it.label to it },
                onSelect = { persist(draft.copy(kind = it)) },
            )
            if (draft.kind.needsRegion) {
                if (state.laneRegionKind == draft.kind && state.laneRegions.isNotEmpty()) {
                    DropdownField(
                        label = "Region",
                        value = draft.region,
                        options = listOf(t("automatic") to "") + state.laneRegions.map {
                            (if (it.name == it.code) it.code else "${it.name} (${it.code})") to it.code
                        },
                        onSelect = { persist(draft.copy(region = it)) },
                    )
                }
                OutlinedTextField(
                    value = draft.region,
                    onValueChange = { draft = draft.copy(region = it) },
                    label = { Text(t("region")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(onClick = { client.fetchLaneRegions(draft.kind) }) {
                    Text(t("refresh_regions"))
                }
                OutlinedTextField(
                    value = draft.city,
                    onValueChange = { draft = draft.copy(city = it) },
                    label = { Text(t("city")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                DropdownField(
                    label = t("carrier"),
                    value = draft.carrier,
                    options = listOf(
                        "Auto" to "auto",
                        "HTTP/2" to "h2",
                        "HTTP/1.1" to "h1",
                        "HTTP/3" to "h3",
                    ),
                    onSelect = { persist(draft.copy(carrier = it)) },
                )
            }
            if (draft.kind == LaneKind.PSIPHON || draft.kind == LaneKind.PSIPHON_CDN) {
                OutlinedTextField(
                    value = draft.psiphonProtocol,
                    onValueChange = { persist(draft.copy(psiphonProtocol = it)) },
                    label = { Text("Psiphon protocol") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Blank keeps the lane default; direct or cdn_fronting selects the Psiphon tunnel protocol.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (draft.kind == LaneKind.WARP) {
                DropdownField(
                    label = t("warp_mode"),
                    value = draft.warpMode,
                    options = listOf(
                        "Auto" to "auto",
                        "WireGuard" to "wireguard",
                        "MASQUE" to "masque",
                        "GOOL" to "gool",
                        "GOOL classic" to "gool-classic",
                        "MIM" to "mim",
                    ),
                    onSelect = { persist(draft.copy(warpMode = it)) },
                )
                Text(
                    t("warp_is_connection"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (draft.kind != LaneKind.OFF && draft.kind != LaneKind.WARP) {
                ToggleRow(
                    title = t("chain_warp"),
                    checked = draft.chainWarp,
                    onCheckedChange = { persist(draft.copy(chainWarp = it)) },
                    subtitle = t("route_warp_first"),
                )
                DropdownField(
                    label = t("udp_via"),
                    value = draft.udpVia,
                    options = listOf(
                        t("lane_default") to "",
                        "direct" to "direct",
                        "block" to "block",
                        "warp" to "warp",
                        "psiphon" to "psiphon",
                        "psiphon-cdn" to "psiphon-cdn",
                    ),
                    onSelect = { persist(draft.copy(udpVia = it)) },
                )
            }
        }
        SectionCard(title = t("foxy_account")) {
            Text(
                if (state.foxyEmail.isBlank()) t("not_signed_in") else state.foxyEmail,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                t("foxy_card_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
