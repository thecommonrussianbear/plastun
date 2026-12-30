package app.plastun
import app.plastun.core.AppUpdates
import org.json.JSONObject
import org.junit.Test
import org.junit.Assert.*

class AppUpdatesTest {
    private fun release(tag:String)=JSONObject().put("tag_name",tag).put("draft",false).put("prerelease",false)
    @Test fun numericOrdering(){
        assertNotNull(AppUpdates.compare("1.9.9",release("v1.10.0")).second)
        assertNull(AppUpdates.compare("2.0.0",release("v1.10.0")).second)
        assertNull(AppUpdates.compare("1.0.0",release("v1.0.0")).second)
        assertNotNull(AppUpdates.compare("1.0.0-dev",release("v1.0.0")).second)
    }
    @Test fun invalidRelease(){
        for(tag in listOf("v1.0.0/../../","v2.0.1-dev","v01.1.1","v1.0"))assertTrue(runCatching{AppUpdates.compare("0.1.0",release(tag))}.isFailure)
        assertTrue(runCatching{AppUpdates.compare("0.1.0",release("v2.0.0").put("draft",true))}.isFailure)
    }
}
