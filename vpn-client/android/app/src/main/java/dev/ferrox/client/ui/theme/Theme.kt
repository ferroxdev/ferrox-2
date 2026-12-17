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
    val neutral: Color,
    val cardBorder: Color,
)

val LocalFerroxColors = staticCompositionLocalOf {
    FerroxColors(
        connected = Color(0xFF30D158),
        onConnected = Color(0xFF042015),
        warning = Color(0xFFFFB340),
        neutral = Color(0xFF8E8E93),
        cardBorder = Color(0xFF252B38),
    )
}

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6EA8FE),
    onPrimary = Color(0xFF071426),
    primaryContainer = Color(0xFF14345F),
    onPrimaryContainer = Color(0xFFDCEBFF),
    inversePrimary = Color(0xFF2563EB),
    secondary = Color(0xFF4ADE9A),
    onSecondary = Color(0xFF042015),
    secondaryContainer = Color(0xFF0F3D2E),
    onSecondaryContainer = Color(0xFFB8F7DF),
    tertiary = Color(0xFFFFB340),
    onTertiary = Color(0xFF3F2A00),
    tertiaryContainer = Color(0xFF573B00),
    onTertiaryContainer = Color(0xFFFFE7BF),
    background = Color(0xFF090B10),
    onBackground = Color(0xFFEEF1F6),
    surface = Color(0xFF11141B),
    onSurface = Color(0xFFEEF1F6),
    surfaceVariant = Color(0xFF181C26),
    onSurfaceVariant = Color(0xFF9AA3B2),
    surfaceContainerLowest = Color(0xFF05070B),
    surfaceContainerLow = Color(0xFF0B0E14),
    surfaceContainer = Color(0xFF11141B),
    surfaceContainerHigh = Color(0xFF171B24),
    surfaceContainerHighest = Color(0xFF1D2230),
    surfaceTint = Color(0xFF6EA8FE),
    outline = Color(0xFF3A4356),
    outlineVariant = Color(0xFF252B38),
    error = Color(0xFFFF6B6B),
    onError = Color(0xFF2B0808),
    errorContainer = Color(0xFF5A1919),
    onErrorContainer = Color(0xFFFFDAD6),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBE8FF),
    onPrimaryContainer = Color(0xFF081C3E),
    inversePrimary = Color(0xFF6EA8FE),
    secondary = Color(0xFF0A7A63),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFB8F7E7),
    onSecondaryContainer = Color(0xFF00382D),
    tertiary = Color(0xFF8C5A00),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFE7BF),
    onTertiaryContainer = Color(0xFF3F2A00),
    background = Color(0xFFF5F6F8),
    onBackground = Color(0xFF11131B),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF11131B),
    surfaceVariant = Color(0xFFEEF1F6),
    onSurfaceVariant = Color(0xFF5F6B7A),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAFBFD),
    surfaceContainer = Color(0xFFF0F2F6),
    surfaceContainerHigh = Color(0xFFE8ECF3),
    surfaceContainerHighest = Color(0xFFE0E5EE),
    surfaceTint = Color(0xFF2563EB),
    outline = Color(0xFFC4CBD8),
    outlineVariant = Color(0xFFDFE4EC),
    error = Color(0xFFD70015),
    onError = Color.White,
)

private val DarkFerroxColors = FerroxColors(
    connected = Color(0xFF30D158),
    onConnected = Color(0xFF042015),
    warning = Color(0xFFFFB340),
    neutral = Color(0xFF8E8E93),
    cardBorder = Color(0xFF252B38),
)

private val LightFerroxColors = FerroxColors(
    connected = Color(0xFF1A7F37),
    onConnected = Color.White,
    warning = Color(0xFF9A6400),
    neutral = Color(0xFF6B7280),
    cardBorder = Color(0xFFE2E6ED),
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
