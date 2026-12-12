package dev.ferrox.client.vpn

import dev.ferrox.client.model.Settings

internal data class SplitTunnelPlan(val include: Boolean, val packages: List<String>)

internal object SplitTunnelSelector {
    fun forSettings(settings: Settings, selfPackage: String): SplitTunnelPlan {
        val include = settings.perApp && settings.perAppMode == "include"
        val packages = if (settings.perApp) {
            settings.perAppPackages.filter { it != selfPackage }
        } else {
            emptyList()
        }
        return SplitTunnelPlan(include, packages)
    }
}
