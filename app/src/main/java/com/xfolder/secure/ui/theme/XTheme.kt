package com.xfolder.secure.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * X-Vault Tasarım Sistemi — renk belirteçleri.
 *
 * Palet: "siber-siyah + neon-siyan" (gölge-mod sistem uygulaması).
 * Tüm ekranlar bu belirteçleri kullanır; ham hex kodu ekranlarda YASAK
 * (tutarlılık + tek noktadan tema değişimi).
 */
object XPalette {
    /** Uygulama zemini (neredeyse siyah; OLED dostu). */
    val Void = Color(0xFF08080A)

    /** Kart/panel yüzeyi. */
    val Surface = Color(0xFF101318)

    /** Yükseltilmiş yüzey (çip, araç çubuğu). */
    val SurfaceHigh = Color(0xFF161A21)

    /** Vurgu: neon siyan. */
    val Neon = Color(0xFF00F0FF)

    /** Vurgu (sönük): kenarlık/ikincil. */
    val NeonDim = Color(0xFF0A6E78)

    /** Birincil metin. */
    val Text = Color(0xFFE6EAF2)

    /** İkincil metin. */
    val TextDim = Color(0xFF9AA3B2)

    /** Durum: sağlıklı/çalışıyor. */
    val Success = Color(0xFF3DDC84)

    /** Durum: uyarı/bekliyor. */
    val Warning = Color(0xFFFFC857)

    /** Durum: hata/tehlike. */
    val Danger = Color(0xFFFF5C7A)

    /** İnce ayraç/kenarlık. */
    val Outline = Color(0xFF232A33)
}

/** Boşluk ölçeği (4dp tabanlı ızgara). */
object XSpace {
    val xs = 4.dp
    val s = 8.dp
    val m = 12.dp
    val l = 16.dp
    val xl = 24.dp
}

/** Köşe yarıçapı ölçeği. */
object XRadius {
    val s = RoundedCornerShape(6.dp)
    val m = RoundedCornerShape(12.dp)
    val l = RoundedCornerShape(20.dp)
}

/** Terminal tipografisi (uçbirim ızgarası ve günlükleri için). */
val XTerminalType = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Normal,
    fontSize = 12.sp,
    lineHeight = 14.sp,
)

private val XDarkColors = darkColorScheme(
    primary = XPalette.Neon,
    onPrimary = XPalette.Void,
    primaryContainer = XPalette.NeonDim,
    onPrimaryContainer = XPalette.Text,
    secondary = XPalette.NeonDim,
    onSecondary = XPalette.Text,
    background = XPalette.Void,
    onBackground = XPalette.Text,
    surface = XPalette.Surface,
    onSurface = XPalette.Text,
    surfaceVariant = XPalette.SurfaceHigh,
    onSurfaceVariant = XPalette.TextDim,
    outline = XPalette.Outline,
    error = XPalette.Danger,
    onError = XPalette.Void,
)

private val XShapes = Shapes(
    small = XRadius.s,
    medium = XRadius.m,
    large = XRadius.l,
)

private val XTypography = Typography(
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Normal,
        fontSize = 11.sp,
        lineHeight = 14.sp,
    ),
)

/**
 * X-Vault tema sarmalayıcısı.
 *
 * Tüm Compose ekranları bununla sarılır (Activity kökünde bir kez).
 * Karanlık-yalnız palet: gölge-mod sistem aracı için bilinçli karar
 * (aydınlık modda ekranın "sızdırması" istenmez).
 */
@Composable
fun XFolderTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = XDarkColors,
        typography = XTypography,
        shapes = XShapes,
        content = content,
    )
}
