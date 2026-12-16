package dev.ferrox.client.data

import dev.ferrox.client.model.Settings
import dev.ferrox.client.ui.screens.settingsPortsValid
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
}
