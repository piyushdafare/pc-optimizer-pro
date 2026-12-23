package com.pcoptimizerpro.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val ApexDarkScheme = darkColorScheme(
    primary = AccentBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF0A325C),
    onPrimaryContainer = Color(0xFFD6E9FF),
    secondary = StatusGreen,
    onSecondary = Color(0xFF06210E),
    secondaryContainer = Color(0xFF10381C),
    onSecondaryContainer = Color(0xFFC8F7D4),
    tertiary = StatusAmber,
    onTertiary = Color(0xFF281800),
    error = StatusRed,
    onError = Color.White,
    background = BgObsidian,
    onBackground = TextPrimaryDark,
    surface = SurfaceElevated,
    onSurface = TextPrimaryDark,
    surfaceVariant = SurfaceCard,
    onSurfaceVariant = TextSecondaryDark,
    surfaceContainerLowest = BgObsidian,
    surfaceContainerLow = SurfaceElevated,
    surfaceContainer = SurfaceCard,
    surfaceContainerHigh = Color(0xFF212630),
    surfaceContainerHighest = BorderSlate,
    outline = BorderSlate,
    outlineVariant = Color(0xFF1E232C),
)

private val ApexLightScheme = lightColorScheme(
    primary = AccentBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD9ECFF),
    onPrimaryContainer = Color(0xFF002B54),
    secondary = Color(0xFF1A9E3C),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD6F5DD),
    onSecondaryContainer = Color(0xFF083414),
    tertiary = Color(0xFFC77700),
    onTertiary = Color.White,
    error = StatusRed,
    onError = Color.White,
    background = BgLight,
    onBackground = TextPrimaryLight,
    surface = SurfaceLight,
    onSurface = TextPrimaryLight,
    surfaceVariant = SurfaceCardLight,
    onSurfaceVariant = TextSecondaryLight,
    surfaceContainerLowest = SurfaceLight,
    surfaceContainerLow = Color(0xFFF8F9FB),
    surfaceContainer = SurfaceCardLight,
    surfaceContainerHigh = Color(0xFFE5E9F0),
    surfaceContainerHighest = BorderLight,
    outline = BorderLight,
    outlineVariant = Color(0xFFE2E6EE),
)

enum class ThemeMode {
    SYSTEM,
    DARK,
    LIGHT,
}

@Composable
fun ApexOptTheme(
    themeMode: ThemeMode = ThemeMode.DARK,
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    val useDark = when (themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
    }

    val colorScheme = if (dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        val context = LocalContext.current
        if (useDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else {
        if (useDark) ApexDarkScheme else ApexLightScheme
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = ApexTypography,
        content = content,
    )
}
