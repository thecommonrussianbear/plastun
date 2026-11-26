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
    val Bg = Color(0xFF040804)
    val Panel = Color(0xFF0A130B)
    val Border = Color(0xFF1E5A2C)
    val Green = Color(0xFF39FF6A)
    val GreenDim = Color(0xFF239A44)
    val Text = Color(0xFFB9F5C9)
    val TextDim = Color(0xFF6FA57F)
    val Amber = Color(0xFFFFB000)
    val Red = Color(0xFFFF4D4D)
    val Shadow = Color(0xFF0F2E17)

    /** 8-bit display font (headings, buttons). */
    val Display = FontFamily(Font(R.font.pressstart2p))

    /** Readable pixel font with Cyrillic (body text). */
    val Dot = FontFamily(Font(R.font.dotgothic16))
}

private val PxTypography = Typography(
    headlineMedium = TextStyle(fontFamily = Px.Display, fontSize = 20.sp, lineHeight = 26.sp, color = Px.Green),
    titleMedium = TextStyle(fontFamily = Px.Display, fontSize = 12.sp, lineHeight = 18.sp, color = Px.Green),
    titleSmall = TextStyle(fontFamily = Px.Display, fontSize = 10.sp, lineHeight = 14.sp, color = Px.Green),
    bodyLarge = TextStyle(fontFamily = Px.Dot, fontSize = 17.sp, lineHeight = 22.sp, color = Px.Text),
    bodyMedium = TextStyle(fontFamily = Px.Dot, fontSize = 15.sp, lineHeight = 20.sp, color = Px.Text),
    bodySmall = TextStyle(fontFamily = Px.Dot, fontSize = 13.sp, lineHeight = 17.sp, color = Px.TextDim),
    labelLarge = TextStyle(fontFamily = Px.Display, fontSize = 11.sp, lineHeight = 14.sp),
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
