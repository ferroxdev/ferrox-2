package dev.ferrox.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6C9BFF),
    onPrimary = Color(0xFF06101F),
    primaryContainer = Color(0xFF1B2A4A),
    onPrimaryContainer = Color(0xFFD8E4FF),
    secondary = Color(0xFF56D6A4),
    onSecondary = Color(0xFF032016),
    secondaryContainer = Color(0xFF123A2C),
    onSecondaryContainer = Color(0xFFB8F5DC),
    background = Color(0xFF080B11),
    onBackground = Color(0xFFE7ECF5),
    surface = Color(0xFF10151F),
    onSurface = Color(0xFFE7ECF5),
    surfaceVariant = Color(0xFF1A2130),
    onSurfaceVariant = Color(0xFFAAB4C6),
    outline = Color(0xFF2A3345),
    error = Color(0xFFFF7A7A),
    onError = Color(0xFF2A0606),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF2F62D8),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE6FF),
    onPrimaryContainer = Color(0xFF0A1B3D),
    secondary = Color(0xFF0F8F63),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFC8F5E3),
    onSecondaryContainer = Color(0xFF04301F),
    background = Color(0xFFF3F6FB),
    onBackground = Color(0xFF11151C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF11151C),
    surfaceVariant = Color(0xFFE7ECF5),
    onSurfaceVariant = Color(0xFF4A5568),
    outline = Color(0xFFC5CEDD),
    error = Color(0xFFB3261E),
)

@Composable
fun FerroxTheme(dark: Boolean, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        content = content,
    )
}
