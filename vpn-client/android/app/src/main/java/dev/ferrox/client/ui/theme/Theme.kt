package dev.ferrox.client.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Immutable
data class FerroxColors(
    val connected: Color,
    val onConnected: Color,
    val warning: Color,
    val onWarning: Color,
    val neutral: Color,
    val signal: Color,
    val onSignal: Color,
    val aurora: List<Color>,
    val cardBorder: Color,
    val glow: Color,
)

val LocalFerroxColors = staticCompositionLocalOf {
    FerroxColors(
        connected = Color(0xFF4ADE9A),
        onConnected = Color(0xFF042015),
        warning = Color(0xFFFFC46B),
        onWarning = Color(0xFF2A1800),
        neutral = Color(0xFF8A8FA3),
        signal = Color(0xFF77E6C4),
        onSignal = Color(0xFF00291F),
        aurora = listOf(Color(0xFF7C6CFF), Color(0xFF4CD7F0), Color(0xFF5CE3A7)),
        cardBorder = Color(0xFF232838),
        glow = Color(0x337C6CFF),
    )
}

private val DarkColors = darkColorScheme(
    primary = Color(0xFFB9AEFF),
    onPrimary = Color(0xFF191046),
    primaryContainer = Color(0xFF2D2472),
    onPrimaryContainer = Color(0xFFECE8FF),
    inversePrimary = Color(0xFF5849D6),
    secondary = Color(0xFF6FE6C5),
    onSecondary = Color(0xFF00382D),
    secondaryContainer = Color(0xFF0D4B3D),
    onSecondaryContainer = Color(0xFFB8F7E7),
    tertiary = Color(0xFFFFC46B),
    onTertiary = Color(0xFF3F2A00),
    tertiaryContainer = Color(0xFF573B00),
    onTertiaryContainer = Color(0xFFFFE7BF),
    background = Color(0xFF05060A),
    onBackground = Color(0xFFEAECF6),
    surface = Color(0xFF080A10),
    onSurface = Color(0xFFEAECF6),
    surfaceVariant = Color(0xFF151924),
    onSurfaceVariant = Color(0xFFAAB0C4),
    surfaceContainerLowest = Color(0xFF030408),
    surfaceContainerLow = Color(0xFF090B12),
    surfaceContainer = Color(0xFF0D1018),
    surfaceContainerHigh = Color(0xFF131724),
    surfaceContainerHighest = Color(0xFF181D2C),
    surfaceTint = Color(0xFFB9AEFF),
    outline = Color(0xFF3A4055),
    outlineVariant = Color(0xFF222738),
    error = Color(0xFFFF8A90),
    onError = Color(0xFF33070A),
    errorContainer = Color(0xFF52161B),
    onErrorContainer = Color(0xFFFFDADB),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF5546D6),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE6E2FF),
    onPrimaryContainer = Color(0xFF181046),
    inversePrimary = Color(0xFFB9AEFF),
    secondary = Color(0xFF08795F),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFB8F7E7),
    onSecondaryContainer = Color(0xFF00382D),
    tertiary = Color(0xFF8C5A00),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFE7BF),
    onTertiaryContainer = Color(0xFF3F2A00),
    background = Color(0xFFF7F7FC),
    onBackground = Color(0xFF11131C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF11131C),
    surfaceVariant = Color(0xFFE9EBF5),
    onSurfaceVariant = Color(0xFF4C5266),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFBFCFF),
    surfaceContainer = Color(0xFFF3F4FA),
    surfaceContainerHigh = Color(0xFFECEEF7),
    surfaceContainerHighest = Color(0xFFE5E8F3),
    surfaceTint = Color(0xFF5546D6),
    outline = Color(0xFFC9CDDC),
    outlineVariant = Color(0xFFE1E4EF),
    error = Color(0xFFB3261E),
    onError = Color.White,
)

private val DarkFerroxColors = FerroxColors(
    connected = Color(0xFF4ADE9A),
    onConnected = Color(0xFF042015),
    warning = Color(0xFFFFC46B),
    onWarning = Color(0xFF2A1800),
    neutral = Color(0xFF8A8FA3),
    signal = Color(0xFF77E6C4),
    onSignal = Color(0xFF00291F),
    aurora = listOf(Color(0xFF8B7BFF), Color(0xFF4CD7F0), Color(0xFF5CE3A7)),
    cardBorder = Color(0xFF202636),
    glow = Color(0x337C6CFF),
)

private val LightFerroxColors = FerroxColors(
    connected = Color(0xFF0E8A5F),
    onConnected = Color.White,
    warning = Color(0xFF8C5A00),
    onWarning = Color.White,
    neutral = Color(0xFF6C7286),
    signal = Color(0xFF0B7A63),
    onSignal = Color.White,
    aurora = listOf(Color(0xFF5546D6), Color(0xFF0C8EA8), Color(0xFF0E8A5F)),
    cardBorder = Color(0xFFE0E3EF),
    glow = Color(0x1F5546D6),
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val AppTypography = Typography().let { base ->
    base.copy(
        displaySmall = base.displaySmall.copy(
            fontWeight = FontWeight.Bold,
            letterSpacing = (-1.4).sp,
        ),
        headlineLarge = base.headlineLarge.copy(
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-1.0).sp,
        ),
        headlineMedium = base.headlineMedium.copy(
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.8).sp,
        ),
        headlineSmall = base.headlineSmall.copy(
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.5).sp,
        ),
        titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp),
        titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.1).sp),
        labelLarge = base.labelLarge.copy(fontWeight = FontWeight.SemiBold),
        labelMedium = base.labelMedium.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.2.sp),
    )
}

@Composable
fun FerroxTheme(dark: Boolean, content: @Composable () -> Unit) {
    CompositionLocalProvider(
        LocalFerroxColors provides if (dark) DarkFerroxColors else LightFerroxColors,
    ) {
        MaterialTheme(
            colorScheme = if (dark) DarkColors else LightColors,
            typography = AppTypography,
            shapes = AppShapes,
            content = content,
        )
    }
}
