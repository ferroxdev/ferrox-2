package dev.ferrox.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutePlanTest {
    @Test
    fun capturesEverythingWhenNothingIsExcluded() {
        assertEquals(
            listOf(RouteCidr("0.0.0.0", 0), RouteCidr("0:0:0:0:0:0:0:0", 0)),
            RoutePlan.included(emptyList(), ipv6 = true),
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
            RoutePlan.included(listOf("10.0.0.0/8"), ipv6 = false),
        )
    }

    @Test
    fun reportsNoRoutesWhenEveryFamilyIsExcluded() {
        assertTrue(
            RoutePlan.included(listOf("0.0.0.0/0", "::/0"), ipv6 = true).isEmpty(),
        )
    }

    @Test
    fun normalizesHostBitsAndIgnoresInvalidEntries() {
        assertEquals(
            RoutePlan.included(listOf("10.0.0.0/8"), ipv6 = false),
            RoutePlan.included(listOf("10.9.8.7/8", "not-a-cidr", "300.0.0.0/8"), ipv6 = false),
        )
    }

    @Test
    fun leavesIPv6OutUntilTheTunnelCarriesIt() {
        assertTrue(RoutePlan.included(emptyList(), ipv6 = false).none { it.address.contains(':') })
        assertTrue(
            RoutePlan.included(listOf("fd00::/8"), ipv6 = true) !=
                RoutePlan.included(emptyList(), ipv6 = true),
        )
    }
}
