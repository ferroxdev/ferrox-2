package dev.ferrox.client.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import dev.ferrox.client.data.bestEffort
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.model.ProxyMode

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val client = FerroxClient.get(context)
        val settings = client.state.value.settings
        if (!settings.autoConnect) return
        if (!settings.tun && settings.mode != ProxyMode.TUN) {
            bestEffort {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, ProxyService::class.java).setAction(ProxyService.ACTION_START),
                )
            }
            return
        }
        if (VpnService.prepare(context) != null) return
        bestEffort {
            ContextCompat.startForegroundService(context, Intent(context, FerroxVpnService::class.java))
        }
    }
}
