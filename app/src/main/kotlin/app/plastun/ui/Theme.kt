package app.plastun.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import app.plastun.R

/** Terminal palette: phosphor green on near-black, amber for warnings, red for errors. */
object Px {
    val Bg = Color(0xFF050807)
    val Panel = Color(0xFF0D1411)
    val Border = Color(0xFF1E5A2C)
    val Green = Color(0xFF39FF88)
    val GreenDim = Color(0xFF239A44)
    val Text = Color(0xFFE6F2EB)
    val TextDim = Color(0xFF91A99B)
    val Amber = Color(0xFFFFB547)
    val Red = Color(0xFFFF5C68)
    val Shadow = Color(0xFF0F2E17)

    val Digits = FontFamily(Font(R.font.dotgothic16))

    /** 8-bit display font for section headings. */
    val Display = FontFamily(Font(R.font.pressstart2p))

}

private val PxTypography = Typography(
    headlineMedium = TextStyle(fontFamily = Px.Display, fontSize = 20.sp, lineHeight = 26.sp, color = Px.Green),
    titleMedium = TextStyle(fontFamily = Px.Display, fontSize = 12.sp, lineHeight = 18.sp, color = Px.Green),
    titleSmall = TextStyle(fontFamily = Px.Display, fontSize = 10.sp, lineHeight = 14.sp, color = Px.Green),
    bodyLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 17.sp, lineHeight = 22.sp, color = Px.Text),
    bodyMedium = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 15.sp, lineHeight = 20.sp, color = Px.Text),
    bodySmall = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 13.sp, lineHeight = 17.sp, color = Px.TextDim),
    labelLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 16.sp, lineHeight = 21.sp),
)

@Composable
fun PlastunTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Px.Green,
            onPrimary = Px.Bg,
            background = Px.Bg,
            onBackground = Px.Text,
            surface = Px.Panel,
            onSurface = Px.Text,
            error = Px.Red,
        ),
        typography = PxTypography,
        content = content,
    )
}
