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
    @Test fun localRealityBuildAcceptsOnlyStableUpdates(){
        val local="0.4.11-reality.68"
        assertNotNull(AppUpdates.compare(local,release("v0.4.11")).second)
        assertNotNull(AppUpdates.compare(local,release("v0.4.12")).second)
        assertNull(AppUpdates.compare(local,release("v0.4.10")).second)
        assertTrue(runCatching{AppUpdates.compare(local,release("v0.4.11-reality.69"))}.isFailure)
    }
    @Test fun onlyOfficialReleaseLinks(){
        val response = release("v1.0.0").put("html_url", "https://example.org/unrelated")
        assertEquals("https://github.com/thecommonrussianbear/plastun/releases/tag/v1.0.0",
            AppUpdates.compare("0.4.11-reality.68",response).second)
    }
    @Test fun invalidRelease(){
        for(tag in listOf("v1.0.0/../../","v2.0.1-dev","v01.1.1","v1.0"))assertTrue(runCatching{AppUpdates.compare("0.1.0",release(tag))}.isFailure)
        assertTrue(runCatching{AppUpdates.compare("0.1.0",release("v2.0.0").put("draft",true))}.isFailure)
    }
}
