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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightColors = lightColorScheme(
    primary = Color(0xFF006675),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD8F0F2),
    onPrimaryContainer = Color(0xFF004651),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF88D3DE),
    onPrimary = Color(0xFF00363E),
    primaryContainer = Color(0xFF124B55),
    onPrimaryContainer = Color(0xFFC8F4FA),
)

/** Keep body text readable at larger font scales. */
private val AppTypography = Typography(
    headlineSmall = TextStyle(fontWeight = FontWeight.Bold, fontSize = 22.sp, lineHeight = 28.sp),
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

@Composable
fun SharkTheme(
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
    // Keep Android's dynamic controls and a neutral background for both themes.
    val surfaces = if (darkTheme) colorScheme.copy(
        background = Color(0xFF101419),
        surface = Color(0xFF1C222A),
        surfaceVariant = Color(0xFF2A333E),
        onSurface = Color(0xFFECF0F6),
        onSurfaceVariant = Color(0xFFBDC9D9),
        outlineVariant = Color(0xFF333D48),
    ) else colorScheme.copy(
        background = Color(0xFFF4F6FA),
        surface = Color.White,
        surfaceVariant = Color(0xFFEDF2F8),
        onSurface = Color(0xFF111A2C),
        onSurfaceVariant = Color(0xFF48586E),
        outlineVariant = Color(0xFFE5EAF0),
    )
    MaterialTheme(colorScheme = surfaces, typography = AppTypography, shapes = AppShapes, content = content)
}
