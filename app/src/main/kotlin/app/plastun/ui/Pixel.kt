package app.plastun.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/** A bordered box with a tab-like title: "▌ TITLE". */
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
            style = MaterialTheme.typography.titleSmall.copy(color = Px.Bg),
            modifier = Modifier.background(accent).padding(horizontal = 4.dp, vertical = 4.dp),
        )
        Column(
            Modifier
                .fillMaxWidth()
                .border(2.dp, accent)
                .background(Px.Panel)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            content = content,
        )
    }
}

enum class PixelButtonKind { PRIMARY, SECONDARY, DANGER }

/** Square button with a hard drop shadow that "sinks" when pressed. */
@Composable
fun PixelButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    kind: PixelButtonKind = PixelButtonKind.SECONDARY,
    height: Dp = 48.dp,
) {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val color = when {
        !enabled -> Px.Border
        kind == PixelButtonKind.DANGER -> Px.Amber
        else -> Px.Green
    }
    val fill = if (kind == PixelButtonKind.PRIMARY && enabled) color else Px.Bg
    val textColor = when {
        !enabled -> Px.TextDim
        kind == PixelButtonKind.PRIMARY -> Px.Bg
        else -> color
    }
    val shift = if (pressed) 4.dp else 0.dp
    Box(modifier.padding(end = 4.dp, bottom = 4.dp)) {
        Box(
            Modifier
                .matchParentSize()
                .offset(4.dp, 4.dp)
                .background(Px.Shadow),
        )
        Box(
            Modifier
                .fillMaxWidth()
                .heightIn(min = height)
                .offset(shift, shift)
                .background(fill)
                .border(2.dp, color)
                .clickable(interactionSource = source, indication = null, enabled = enabled, onClick = onClick)
                .padding(horizontal = 12.dp, vertical = 6.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text.uppercase(),
                style = MaterialTheme.typography.labelLarge.copy(color = textColor),
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
        }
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

@Composable
fun BlinkingCursor(color: Color = Px.Green) {
    var on by remember { mutableStateOf(true) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(530)
            on = !on
        }
    }
    Text("_", style = MaterialTheme.typography.headlineMedium.copy(color = if (on) color else Color.Transparent))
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
