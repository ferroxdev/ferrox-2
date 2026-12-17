package dev.ferrox.client.data

import dev.ferrox.client.model.Settings

internal fun settingsPortsValid(value: Settings): Boolean {
    val enabledPorts = listOf(
        value.localSocksPort.takeIf { value.localSocksEnabled },
        value.localHttpPort.takeIf { value.localHttpEnabled },
        value.localMixedPort.takeIf { value.localMixedEnabled },
    ).filterNotNull()
    val fixed = enabledPorts.filter { it != 0 }
    return enabledPorts.isNotEmpty() &&
        enabledPorts.all { it in 0..65535 } &&
        value.engineSocksPort in 0..65535 &&
        fixed.size == fixed.toSet().size &&
        (value.engineSocksPort == 0 || value.engineSocksPort !in fixed)
}

internal fun normalizeSettingsPorts(value: Settings): Settings {
    var next = value
    if (next.localSocksPort !in 0..65535) next = next.copy(localSocksPort = 10808)
    if (next.localHttpPort !in 0..65535) next = next.copy(localHttpPort = 10809)
    if (next.localMixedPort !in 0..65535) next = next.copy(localMixedPort = 10810)
    if (next.engineSocksPort !in 0..65535) next = next.copy(engineSocksPort = 0)
    var socksEnabled = next.localSocksEnabled
    var httpEnabled = next.localHttpEnabled
    var mixedEnabled = next.localMixedEnabled
    if (!socksEnabled && !httpEnabled && !mixedEnabled) socksEnabled = true
    if (next.localHttpPort != 0 && next.localHttpPort == next.localSocksPort) {
        next = next.copy(localHttpPort = 0)
    }
    if (mixedEnabled && next.localMixedPort != 0 &&
        ((socksEnabled && next.localMixedPort == next.localSocksPort) ||
            (httpEnabled && next.localMixedPort == next.localHttpPort))
    ) {
        mixedEnabled = false
    }
    var engine = next.engineSocksPort
    if (engine != 0 &&
        (engine == next.localSocksPort ||
            engine == next.localHttpPort ||
            (mixedEnabled && engine == next.localMixedPort))
    ) {
        engine = 0
    }
    return next.copy(
        localSocksEnabled = socksEnabled,
        localHttpEnabled = httpEnabled,
        localMixedEnabled = mixedEnabled,
        engineSocksPort = engine,
    )
}
