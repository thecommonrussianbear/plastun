package app.plastun.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** A section with one quiet surface. */
@Composable
fun PixelPanel(
    title: String,
    modifier: Modifier = Modifier,
    accent: Color = Px.GreenDim,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier.fillMaxWidth()) {
        Text(
            " $title ",
            style = MaterialTheme.typography.titleSmall.copy(color = if(accent==Px.GreenDim) Px.Green else if(accent==Px.Border) Px.TextDim else accent),
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
        )
        Column(
            Modifier
                .fillMaxWidth()
                .background(Px.Panel)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            content = content,
        )
    }
}

enum class PixelButtonKind { PRIMARY, SECONDARY, DANGER }

@Composable
fun PixelButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    kind: PixelButtonKind = PixelButtonKind.SECONDARY,
    height: Dp = 48.dp,
) {
    val primary=kind==PixelButtonKind.PRIMARY
    val ink=when {
        !enabled -> Px.TextDim
        primary -> Px.Bg
        kind==PixelButtonKind.DANGER -> Px.Amber
        else -> Px.Text
    }
    val host=androidx.compose.ui.platform.LocalView.current
    Box(modifier.fillMaxWidth().heightIn(min=maxOf(height,48.dp))
        .background(if(primary && enabled) Px.Green else Px.Panel)
        .clickable(enabled=enabled,role=androidx.compose.ui.semantics.Role.Button){
            host.performHapticFeedback(android.view.HapticFeedbackConstants.VIRTUAL_KEY)
            onClick()
        }.padding(horizontal=12.dp,vertical=8.dp),contentAlignment=Alignment.Center){
        Text(text,style=MaterialTheme.typography.labelLarge.copy(color=ink),textAlign=TextAlign.Center)
    }
}

/** "[■■■■■□□□□□] 45%": cells stretch to the available width. */
@Composable
fun PixelProgress(percent: Int, modifier: Modifier = Modifier, cells: Int = 20) {
    val filled = (percent.coerceIn(0, 100) * cells + 50) / 100
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("[", style = MaterialTheme.typography.titleMedium)
        Row(
            Modifier.weight(1f).padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            repeat(cells) { i ->
                Box(
                    Modifier
                        .weight(1f)
                        .height(14.dp)
                        .background(if (i < filled) Px.Green else Px.Shadow),
                )
            }
        }
        Text("]", style = MaterialTheme.typography.titleMedium)
        Text(
            "${percent}%".padStart(4),
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.padding(start = 6.dp),
        )
    }
}

/** Status lamp: a solid pixel square. */
@Composable
fun Lamp(color: Color, size: Dp = 12.dp) {
    Box(Modifier.size(size).background(color).border(1.dp, Px.Bg))
}

/** Multi-line terminal input with a pixel border. */
@Composable
fun PixelTextField(value: String, onValueChange: (String) -> Unit, modifier: Modifier = Modifier) {
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        textStyle = MaterialTheme.typography.bodySmall.copy(color = Px.Text),
        cursorBrush = SolidColor(Px.Green),
        modifier = modifier
            .fillMaxWidth()
            .border(2.dp, Px.Border)
            .background(Px.Bg)
            .padding(8.dp),
    )
}
