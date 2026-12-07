package dev.ferrox.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColors = darkColorScheme(
    primary = Color(0xFFA7A3FF),
    onPrimary = Color(0xFF1B1650),
    primaryContainer = Color(0xFF2E2A6B),
    onPrimaryContainer = Color(0xFFE3E1FF),
    secondary = Color(0xFF9FB2CC),
    onSecondary = Color(0xFF0D1622),
    secondaryContainer = Color(0xFF223650),
    onSecondaryContainer = Color(0xFFD6E2F2),
    tertiary = Color(0xFFFFC857),
    onTertiary = Color(0xFF3A2A00),
    tertiaryContainer = Color(0xFF4A3708),
    onTertiaryContainer = Color(0xFFFFE9B8),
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
    primary = Color(0xFF4F46E5),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE2E5FD),
    onPrimaryContainer = Color(0xFF1B1650),
    secondary = Color(0xFF5B6B82),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE4E9F2),
    onSecondaryContainer = Color(0xFF1E2A3D),
    tertiary = Color(0xFFB7791F),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFCEFD2),
    onTertiaryContainer = Color(0xFF4A3200),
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
