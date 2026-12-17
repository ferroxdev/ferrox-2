package dev.ferrox.client.data

import dev.ferrox.client.model.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsPortsTest {
    @Test
    fun mixedOnlyListenerIsValid() {
        val value = Settings(
            localSocksEnabled = false,
            localHttpEnabled = false,
            localMixedEnabled = true,
            localMixedPort = 10810,
        )
        assertTrue(settingsPortsValid(value))
    }

    @Test
    fun mixedCollidingWithSocksIsInvalid() {
        val value = Settings(localMixedPort = 10808)
        assertFalse(settingsPortsValid(value))
    }

    @Test
    fun enginePortCollidingWithMixedIsInvalid() {
        val value = Settings(engineSocksPort = 10810)
        assertFalse(settingsPortsValid(value))
    }

    @Test
    fun disabledMixedWithZeroPortIsValid() {
        val value = Settings(localMixedEnabled = false, localMixedPort = 0)
        assertTrue(settingsPortsValid(value))
    }

    @Test
    fun allListenersDisabledIsInvalid() {
        val value = Settings(
            localSocksEnabled = false,
            localHttpEnabled = false,
            localMixedEnabled = false,
        )
        assertFalse(settingsPortsValid(value))
    }

    @Test
    fun mixedCollidingWithHttpIsInvalid() {
        val value = Settings(localMixedPort = 10809)
        assertFalse(settingsPortsValid(value))
    }

    @Test
    fun collisionWithADisabledListenerIsValid() {
        val value = Settings(localSocksEnabled = false, localSocksPort = 10810)
        assertTrue(settingsPortsValid(value))
    }

    @Test
    fun automaticZeroPortsAreValid() {
        val value = Settings(
            localSocksPort = 0,
            localHttpPort = 0,
            localMixedPort = 0,
        )
        assertTrue(settingsPortsValid(value))
    }

    @Test
    fun normalizationRepairsPortsAndKeepsAListener() {
        val repaired = normalizeSettingsPorts(
            Settings(
                localSocksPort = 10808,
                localHttpPort = 10808,
                localMixedPort = 10808,
                engineSocksPort = 10808,
            ),
        )
        assertTrue(settingsPortsValid(repaired))
        assertEquals(0, repaired.localHttpPort)
        assertFalse(repaired.localMixedEnabled)
        assertEquals(0, repaired.engineSocksPort)
    }

    @Test
    fun normalizationEnablesSocksWhenEveryListenerIsOff() {
        val repaired = normalizeSettingsPorts(
            Settings(
                localSocksEnabled = false,
                localHttpEnabled = false,
                localMixedEnabled = false,
            ),
        )
        assertTrue(settingsPortsValid(repaired))
        assertTrue(repaired.localSocksEnabled)
    }
}
