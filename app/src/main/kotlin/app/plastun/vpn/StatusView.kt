package app.plastun.vpn

/**
 * How a [CoreStatus] is shown: one mapping for the app screen, the quick
 * settings tile and the notification, so they never disagree.
 */
data class StatusView(
    /** Main heading on the Network tab. */
    val title: String,
    val lamp: Lamp,
    /** What the main button (and the tile) does. */
    val action: Action,
    /** Main button label. */
    val actionLabel: String,
    /** Quick settings tile subtitle. */
    val tileSubtitle: String,
    /** Notification text (the speed is appended when connected). */
    val notification: String,
) {
    enum class Lamp { OFF, BUSY, OK, ERROR }

    /** CONNECT: start the VPN; STOP: stop or cancel it; NONE: wait (stopping). */
    enum class Action { CONNECT, STOP, NONE }

    companion object {
        fun of(s: CoreStatus): StatusView = when (s.phase) {
            CorePhase.IDLE, CorePhase.STOPPED -> StatusView("ОТКЛЮЧЕНО", Lamp.OFF, Action.CONNECT, "Подключить", "Выкл", "Отключено")
            CorePhase.STARTING -> StatusView("ЗАПУСК", Lamp.BUSY, Action.STOP, "Отменить", "Запуск", "Запуск…")
            CorePhase.CONNECTING -> if(s.profileMode!="tor") StatusView(
                if(s.torSummary.startsWith("Восстановление соединения")) "ВОССТАНОВЛЕНИЕ" else "ПОДКЛЮЧЕНИЕ",
                Lamp.BUSY,Action.STOP,"Отменить","VPN",s.torSummary.ifBlank { "Подключение…" }
            ) else StatusView(
                "TOR ${s.torBootstrap}%", Lamp.BUSY, Action.STOP, "Отменить", "Tor ${s.torBootstrap}%",
                "Tor ${s.torBootstrap}%: ${s.torSummary}".trimEnd(':', ' '),
            )
            CorePhase.CONNECTED -> if (s.profileMode != "tor" && s.torSummary.startsWith("Ограниченное соединение")) StatusView(
                "ОГРАНИЧЕНО", Lamp.BUSY, Action.STOP, "Отключить", "Ограниченное соединение", s.torSummary
            ) else if(s.profileMode!="tor") StatusView(
                "ПОДКЛЮЧЕНО",Lamp.OK,Action.STOP,"Отключить",s.torSummary.substringBefore(" мс").take(35),s.torSummary
            ) else StatusView("ПОДКЛЮЧЕНО", Lamp.OK, Action.STOP, "Отключить", "Tor", "Подключено")
            CorePhase.STOPPING -> StatusView("ОСТАНОВКА", Lamp.BUSY, Action.NONE, "Отключение…", "Остановка", "Отключение…")
            CorePhase.FAILED -> StatusView(
                "ОШИБКА", Lamp.ERROR, Action.CONNECT, "Подключить", "Ошибка", "Ошибка: ${s.error.orEmpty()}",
            )
        }
    }
}
