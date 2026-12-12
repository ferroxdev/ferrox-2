package dev.ferrox.client.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val DarkColors = darkColorScheme(
    primary = Color(0xFFA9B0FF),
    onPrimary = Color(0xFF11143C),
    primaryContainer = Color(0xFF2B2F73),
    onPrimaryContainer = Color(0xFFE5E6FF),
    inversePrimary = Color(0xFF4A4FB8),
    secondary = Color(0xFF63E3C3),
    onSecondary = Color(0xFF00332A),
    secondaryContainer = Color(0xFF12453C),
    onSecondaryContainer = Color(0xFFBFF6E8),
    tertiary = Color(0xFFFFC66E),
    onTertiary = Color(0xFF3D2A00),
    tertiaryContainer = Color(0xFF503700),
    onTertiaryContainer = Color(0xFFFFE9C2),
    background = Color(0xFF070810),
    onBackground = Color(0xFFE8EBF6),
    surface = Color(0xFF0D0F18),
    onSurface = Color(0xFFE8EBF6),
    surfaceVariant = Color(0xFF191C28),
    onSurfaceVariant = Color(0xFFAEB4C7),
    surfaceContainerLowest = Color(0xFF05060B),
    surfaceContainerLow = Color(0xFF0B0D15),
    surfaceContainer = Color(0xFF10121C),
    surfaceContainerHigh = Color(0xFF151824),
    surfaceContainerHighest = Color(0xFF1A1E2C),
    surfaceTint = Color(0xFFA9B0FF),
    outline = Color(0xFF2B3042),
    outlineVariant = Color(0xFF1E2230),
    error = Color(0xFFFF7E85),
    onError = Color(0xFF2A0609),
    errorContainer = Color(0xFF4A1418),
    onErrorContainer = Color(0xFFFFDADD),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF4A4FB8),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE2E3FF),
    onPrimaryContainer = Color(0xFF11143C),
    inversePrimary = Color(0xFFA9B0FF),
    secondary = Color(0xFF0A7A63),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFBFF6E8),
    onSecondaryContainer = Color(0xFF00332A),
    tertiary = Color(0xFF9A6400),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFE9C2),
    onTertiaryContainer = Color(0xFF3D2A00),
    background = Color(0xFFF6F7FC),
    onBackground = Color(0xFF11131B),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF11131B),
    surfaceVariant = Color(0xFFE9EBF4),
    onSurfaceVariant = Color(0xFF4B5163),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF8F9FD),
    surfaceContainer = Color(0xFFF2F4FA),
    surfaceContainerHigh = Color(0xFFECEFF7),
    surfaceContainerHighest = Color(0xFFE6E9F2),
    surfaceTint = Color(0xFF4A4FB8),
    outline = Color(0xFFCBD0DE),
    outlineVariant = Color(0xFFE3E6EF),
    error = Color(0xFFB3261E),
    onError = Color.White,
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val AppTypography = Typography().let { base ->
    base.copy(
        headlineMedium = base.headlineMedium.copy(
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.4).sp,
        ),
        headlineSmall = base.headlineSmall.copy(
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.3).sp,
        ),
        titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
        titleMedium = base.titleMedium.copy(fontWeight = FontWeight.Medium),
        labelLarge = base.labelLarge.copy(fontWeight = FontWeight.Medium),
    )
}

@Composable
fun FerroxTheme(dark: Boolean, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = AppTypography,
        shapes = AppShapes,
        content = content,
    )
}
