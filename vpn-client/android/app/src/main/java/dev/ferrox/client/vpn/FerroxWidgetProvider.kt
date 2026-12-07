package dev.ferrox.client.vpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews
import androidx.core.content.ContextCompat
import dev.ferrox.client.MainActivity
import dev.ferrox.client.R
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.ProxyMode

class FerroxWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        val state = FerroxClient.get(context).state.value
        for (id in appWidgetIds) render(context, appWidgetManager, id, state)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_TOGGLE -> toggle(context)
            ACTION_OPEN -> open(context)
        }
    }

    private fun toggle(context: Context) {
        val client = FerroxClient.get(context)
        val state = client.state.value
        if (state.settings.biometricLock) {
            open(context)
            return
        }
        val busy = state.connection.isConnected || state.connection.isBusy
        var optimistic: ConnectionState? = null
        when {
            busy -> {
                client.disconnect()
                optimistic = ConnectionState.Disconnecting
            }
            state.settings.tun || state.settings.mode == ProxyMode.TUN -> {
                if (VpnService.prepare(context) == null) {
                    ContextCompat.startForegroundService(
                        context,
                        Intent(context, FerroxVpnService::class.java),
                    )
                    optimistic = ConnectionState.Connecting
                } else {
                    open(context)
                }
            }
            else -> {
                client.connect()
                optimistic = ConnectionState.Connecting
            }
        }
        refresh(
            context,
            optimistic?.let { client.state.value.copy(connection = it) }
                ?: client.state.value,
        )
    }

    private fun open(context: Context) {
        context.startActivity(
            Intent(context, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        )
    }

    companion object {
        const val ACTION_TOGGLE = "dev.ferrox.client.widget.TOGGLE"
        const val ACTION_OPEN = "dev.ferrox.client.widget.OPEN"

        fun refresh(context: Context, state: AppState) {
            val manager = AppWidgetManager.getInstance(context)
            val ids = manager.getAppWidgetIds(
                android.content.ComponentName(context, FerroxWidgetProvider::class.java),
            )
            for (id in ids) render(context, manager, id, state)
        }

        private fun render(
            context: Context,
            manager: AppWidgetManager,
            id: Int,
            state: AppState,
        ) {
            val views = RemoteViews(context.packageName, R.layout.ferrox_widget)
            val t: (String) -> String = { I18n.t(state.settings.language, it) }
            val profile = state.profiles.firstOrNull { it.id == state.settings.selectedProfile }
                ?: state.profiles.firstOrNull { it.enabled }
            val lane = state.settings.lane
            val detail = when {
                !lane.kind.isOff -> listOf(lane.kind.label, lane.region)
                    .filter { it.isNotBlank() }
                    .joinToString(" · ")
                profile != null -> "${profile.protocol.label} · ${profile.endpoint()}"
                else -> t("no_profiles")
            }
            views.setTextViewText(
                R.id.widget_status,
                when (state.connection) {
                    ConnectionState.Disconnected -> t("disconnected")
                    ConnectionState.Connecting -> t("connecting")
                    ConnectionState.Connected -> t("connected")
                    ConnectionState.Disconnecting -> t("disconnecting")
                    is ConnectionState.Failed -> t("failed")
                },
            )
            views.setTextViewText(R.id.widget_detail, detail)
            views.setTextViewText(
                R.id.widget_action,
                when {
                    state.connection.isConnected -> t("disconnect")
                    state.connection.isBusy -> t("cancel")
                    state.settings.tun || state.settings.mode == ProxyMode.TUN -> t("open")
                    else -> t("connect")
                },
            )
            views.setOnClickPendingIntent(
                R.id.widget_root,
                PendingIntent.getActivity(
                    context,
                    10,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
            views.setOnClickPendingIntent(
                R.id.widget_action,
                PendingIntent.getBroadcast(
                    context,
                    11,
                    Intent(context, FerroxWidgetProvider::class.java).setAction(ACTION_TOGGLE),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
            manager.updateAppWidget(id, views)
        }
    }
}
