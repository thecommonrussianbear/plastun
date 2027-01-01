package app.plastun

import app.plastun.ui.*
import org.junit.Assert.assertEquals
import org.junit.Test

class DashboardTest {
    @Test fun readableEventTitles(){
        val scan="2026-12-31T23:14:27Z VPN обход 2, 15/60 · работают 15 · Перепроверка 0 · ошибок 0"
        assertEquals("23:14:27  Проверено 15/60 · работают 15",vpnEventTitle(scan))
        assertEquals(false,isLogError(scan))
        assertEquals(true,isLogError(scan.replace("ошибок 0","ошибок 12")))
        val connected="2026-12-31T23:15:02Z VPN первое подключение: нет маршрута → vless PL 1200 кбит/с · ID secret"
        assertEquals("23:15:02  Первое подключение · vless PL",vpnEventTitle(connected))
    }
    @Test fun countryFlags() {
        assertEquals("🇵🇱",flag("pl"))
        assertEquals("",flag("UNKNOWN"))
        assertEquals("",flag("00"))
    }
    @Test fun keepPositionWhileRefreshingValues() {
        fun row(code:String,ms:Long)=CountryChoice(code,code,"",ms)
        val old=listOf(row("de",10),row("fr",20),row("pl",30))
        val fresh=listOf(row("it",2),row("pl",5),row("de",60))
        assertEquals(listOf(row("de",60),row("pl",5),row("it",2)),stableChoices(old,fresh))
        assertEquals(fresh,stableChoices(emptyList(),fresh))
    }
}
