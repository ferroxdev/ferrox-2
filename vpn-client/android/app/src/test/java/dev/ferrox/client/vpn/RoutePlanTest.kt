package dev.ferrox.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutePlanTest {
    @Test
    fun capturesEverythingWhenNothingIsExcluded() {
        assertEquals(
            listOf(RouteCidr("0.0.0.0", 0), RouteCidr("0:0:0:0:0:0:0:0", 0)),
            RoutePlan.included(emptyList()),
        )
    }

    @Test
    fun splitsTheDefaultRouteAroundAnExcludedPrefix() {
        assertEquals(
            listOf(
                RouteCidr("0.0.0.0", 5),
                RouteCidr("8.0.0.0", 7),
                RouteCidr("11.0.0.0", 8),
                RouteCidr("12.0.0.0", 6),
                RouteCidr("16.0.0.0", 4),
                RouteCidr("32.0.0.0", 3),
                RouteCidr("64.0.0.0", 2),
                RouteCidr("128.0.0.0", 1),
            ),
            RoutePlan.included(listOf("10.0.0.0/8")).filterNot { it.address.contains(':') },
        )
    }

    @Test
    fun reportsNoRoutesWhenEveryFamilyIsExcluded() {
        assertTrue(
            RoutePlan.included(listOf("0.0.0.0/0", "::/0")).isEmpty(),
        )
    }

    @Test
    fun normalizesHostBitsAndIgnoresInvalidEntries() {
        assertEquals(
            RoutePlan.included(listOf("10.0.0.0/8")),
            RoutePlan.included(listOf("10.9.8.7/8", "not-a-cidr", "300.0.0.0/8")),
        )
    }

    @Test
    fun blackholesIPv6WhenTheTunnelDoesNotCarryIt() {
        val routes = RoutePlan.included(emptyList())
        assertTrue(routes.any { it.address.contains(':') && it.prefix == 0 })
        assertTrue(routes.any { !it.address.contains(':') && it.prefix == 0 })
    }

    @Test
    fun anExplicitIPv6ExcludeBypassesTheBlackhole() {
        val routes = RoutePlan.included(listOf("::/0"))
        assertFalse(routes.any { it.address.contains(':') })
        assertTrue(routes.any { !it.address.contains(':') && it.prefix == 0 })
    }

    @Test
    fun anExcludedIPv6RangeSplitsTheBlackhole() {
        assertTrue(
            RoutePlan.included(listOf("fd00::/8")) != RoutePlan.included(emptyList()),
        )
    }
}
