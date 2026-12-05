package dev.ferrox.client.vpn

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import dev.ferrox.client.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import dev.ferrox.client.R
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.model.ProxyMode

class FerroxTileService : TileService() {
    private var scope: CoroutineScope? = null
    private var watch: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        val client = FerroxClient.get(this)
        render(client.state.value)
        stopWatching()
        val live = MainScope().also { scope = it }
        watch = live.launch { client.state.collect { render(it) } }
    }

    override fun onStopListening() {
        stopWatching()
        super.onStopListening()
    }

    override fun onDestroy() {
        stopWatching()
        super.onDestroy()
    }

    private fun stopWatching() {
        watch?.cancel()
        watch = null
        scope?.cancel()
        scope = null
    }

    private fun render(state: dev.ferrox.client.model.AppState) {
        val tile = qsTile ?: return
        tile.label = getString(R.string.tile_label)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_notification)
        tile.state = when {
            state.connection.isConnected -> Tile.STATE_ACTIVE
            state.connection.isBusy -> Tile.STATE_UNAVAILABLE
            else -> Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        val client = FerroxClient.get(this)
        val state = client.state.value
        if (state.settings.biometricLock) {
            launchApp()
            return
        }
        if (state.connection.isConnected || state.connection.isBusy) {
            client.disconnect()
            qsTile?.let {
                it.state = Tile.STATE_INACTIVE
                it.updateTile()
            }
            return
        }
        val settings = state.settings
        if (settings.tun || settings.mode == ProxyMode.TUN) {
            if (VpnService.prepare(this) != null) {
                unlockAndRun { launchApp() }
                return
            }
            ContextCompat.startForegroundService(this, Intent(this, FerroxVpnService::class.java))
        } else {
            client.connect()
        }
        qsTile?.let {
            it.state = Tile.STATE_UNAVAILABLE
            it.updateTile()
        }
    }

    private fun launchApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE),
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
