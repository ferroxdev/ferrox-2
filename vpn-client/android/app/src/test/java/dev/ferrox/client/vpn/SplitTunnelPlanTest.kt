package dev.ferrox.client.vpn

import dev.ferrox.client.model.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SplitTunnelPlanTest {
    @Test
    fun include_mode_keeps_the_vpn_app_out_of_its_own_tunnel() {
        val settings = Settings(
            perApp = true,
            perAppMode = "include",
            perAppPackages = listOf("com.example.browser", "dev.ferrox.client"),
        )
        val plan = SplitTunnelSelector.forSettings(settings, "dev.ferrox.client")
        assertTrue(plan.include)
        assertEquals(listOf("com.example.browser"), plan.packages)
    }

    @Test
    fun exclude_mode_lists_the_selected_apps_without_the_vpn_app() {
        val settings = Settings(
            perApp = true,
            perAppMode = "exclude",
            perAppPackages = listOf("dev.ferrox.client", "com.example.browser"),
        )
        val plan = SplitTunnelSelector.forSettings(settings, "dev.ferrox.client")
        assertFalse(plan.include)
        assertEquals(listOf("com.example.browser"), plan.packages)
    }

    @Test
    fun a_whole_device_tunnel_selects_no_apps() {
        val plan = SplitTunnelSelector.forSettings(Settings(), "dev.ferrox.client")
        assertFalse(plan.include)
        assertTrue(plan.packages.isEmpty())
    }
}
