// Test helper for scripts/e2e.sh: a separate app (not excluded from the VPN)
// that fetches a few URLs through the tunnel and logs what it sees.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "app.plastun.probe"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    defaultConfig {
        applicationId = "app.plastun.probe"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
