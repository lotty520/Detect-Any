package com.detectany.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Use dynamic Material colors where supported and a fallback palette elsewhere.
 */
private val LightColors = lightColorScheme(
    primary = Color(0xFF006D65),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCAEFE8),
    onPrimaryContainer = Color(0xFF003933),
    secondary = Color(0xFF575E71),
    secondaryContainer = Color(0xFFDBE2F9),
    tertiary = Color(0xFF705575),
    surface = Color(0xFFF4F7F8),
    surfaceVariant = Color(0xFFE4EAEC),
    onSurface = Color(0xFF17242B),
    onSurfaceVariant = Color(0xFF4B5C63),
    background = Color(0xFFF4F7F8),
    outline = Color(0xFF74777F),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF82D7C8),
    onPrimary = Color(0xFF003731),
    primaryContainer = Color(0xFF005048),
    onPrimaryContainer = Color(0xFFCAEFE8),
    secondary = Color(0xFFBFC6DC),
    secondaryContainer = Color(0xFF3F4759),
    surface = Color(0xFF111318),
    surfaceVariant = Color(0xFF44474E),
    onSurface = Color(0xFFE1E2E9),
    onSurfaceVariant = Color(0xFFC5C6D0),
    background = Color(0xFF111318),
    outline = Color(0xFF8E9099),
)

/** Keep body text readable at larger font scales. */
private val AppTypography = Typography(
    headlineMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 26.sp, lineHeight = 32.sp),
    headlineSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp),
    titleLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 23.sp, lineHeight = 30.sp),
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp),
    labelSmall = TextStyle(fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 15.sp),
)

/** Use consistent shapes for cards and controls. */
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

/** Share the severity scale across scores and badges. */
data class SeverityColors(
    val critical: Color,
    val warning: Color,
    val watch: Color,
    val clean: Color,
)

private val SeverityLight = SeverityColors(
    critical = Color(0xFFC62828),
    warning = Color(0xFF9A4D00),
    watch = Color(0xFF5F6368),
    clean = Color(0xFF2E7D32),
)

private val SeverityDark = SeverityColors(
    critical = Color(0xFFFFB4AB),
    warning = Color(0xFFFFB77C),
    watch = Color(0xFFC4C6D0),
    clean = Color(0xFF8BD894),
)

val LocalSeverityColors = staticCompositionLocalOf { SeverityLight }

/** Monospace emphasis for scores and observations. */
val MonoEmphasis = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.SemiBold,
    fontSize = 14.sp,
)

@Composable
fun DetectAnyTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColors
        else -> LightColors
    }
    // Keep system accents, with a consistent contrast between panels and the page.
    val surfaces = colorScheme.copy(
        background = if (darkTheme) Color(0xFF101519) else Color(0xFFF4F7F8),
        surface = if (darkTheme) Color(0xFF1B2227) else Color.White,
    )
    CompositionLocalProvider(LocalSeverityColors provides if (darkTheme) SeverityDark else SeverityLight) {
        MaterialTheme(
            colorScheme = surfaces,
            typography = AppTypography,
            shapes = AppShapes,
            content = content,
        )
    }
}
