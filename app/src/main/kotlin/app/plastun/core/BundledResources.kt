package app.plastun.core

import android.content.Context
import android.util.Log
import java.io.File

/**
 * Starter resources packed into the APK (assets/bundled). A file is copied to
 * [Paths.resources] when it is missing or older than the bundled copy (the
 * time the APK's copies were downloaded, assets/bundled/fetched-at), so an
 * app update never replaces a fresher download with older bundled data.
 */
object BundledResources {
    const val BRIDGES = SharedPolicy.BRIDGES
    const val GEOIP_RU = SharedPolicy.GEOIP_RU
    const val GEOSITE_RU = SharedPolicy.GEOSITE_RU
    const val GEOSITE_RU_INSIDE = SharedPolicy.GEOSITE_RU_INSIDE
    const val TOR_GEOIP = SharedPolicy.TOR_GEOIP
    const val WHITELIST_VLESS = SharedPolicy.WHITELIST_VLESS

    private const val TAG = "BundledResources"

    fun install(context: Context, paths: Paths) {
        paths.ensure()
        val bundledAt = fetchedAt(context)
            // Unknown age: fall back to the APK's install/update time.
            ?: context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
        for (resource in ResourceUpdater.RESOURCES) {
            val name = resource.name
            val target = paths.resource(name)
            if (target.exists() && target.lastModified() >= bundledAt) continue
            val tmp = File.createTempFile("bundle-", ".tmp", paths.resources)
            try {
                context.assets.open("bundled/$name").use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                }
                if (!tmp.renameTo(target)) error("cannot install $name")
            } finally {
                tmp.delete()
            }
            Log.i(TAG, "installed bundled $name")
        }
    }

    /** When the bundled copies were downloaded ("2026-11-17T11:11:03Z"), in ms. */
    private fun fetchedAt(context: Context): Long? = runCatching {
        val text = context.assets.open("bundled/fetched-at").bufferedReader().use { it.readText().trim() }
        java.time.Instant.parse(text).toEpochMilli()
    }.getOrNull()
}
