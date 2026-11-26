package app.plastun

import app.plastun.core.ResourceUpdater
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SourcesTest {
    /** Every default source URL, for scripts/check-sources.sh (CI checks that they answer). */
    @Test
    fun `writes the default sources`() {
        val lines = ResourceUpdater.RESOURCES.flatMap { r -> r.urls.map { "${r.name}\t$it" } }
        assertTrue(lines.all { it.substringAfter('\t').startsWith("https://") })
        File("build/test-config").mkdirs()
        File("build/test-config/sources.tsv").writeText(lines.joinToString("\n", postfix = "\n"))
    }
}
