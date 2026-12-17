package dev.ferrox.client.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val timeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.US)
    .withZone(ZoneId.systemDefault())
private val clockFormatter = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.US)
    .withZone(ZoneId.systemDefault())

fun copyPlain(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun copySensitive(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText(label, text)
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    clipboard.setPrimaryClip(clip)
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = listOf("KiB", "MiB", "GiB", "TiB")
    var value = bytes.toDouble()
    var unit = -1
    while (value >= 1024 && unit < units.size - 1) {
        value /= 1024
        unit++
    }
    return when {
        value >= 100 -> String.format(Locale.US, "%.0f %s", value, units[unit])
        value >= 10 -> String.format(Locale.US, "%.1f %s", value, units[unit])
        else -> String.format(Locale.US, "%.2f %s", value, units[unit])
    }
}

fun formatSpeed(bytes: Long): String = "${formatBytes(bytes)}/s"

fun formatDuration(millis: Long): String {
    if (millis <= 0) return "0s"
    val seconds = millis / 1000
    val days = seconds / 86_400
    val hours = (seconds % 86_400) / 3600
    val minutes = (seconds % 3600) / 60
    val secs = seconds % 60
    return when {
        days > 0 -> "${days}d ${hours}h"
        hours > 0 -> "${hours}h ${minutes}m"
        minutes > 0 -> "${minutes}m ${secs}s"
        else -> "${secs}s"
    }
}

fun formatTime(millis: Long): String {
    if (millis <= 0) return "—"
    return timeFormatter.format(Instant.ofEpochMilli(millis))
}

fun formatClock(millis: Long): String {
    if (millis <= 0) return "--:--:--"
    return clockFormatter.format(Instant.ofEpochMilli(millis))
}
