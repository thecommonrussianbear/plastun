import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val nativeBuild = rootProject.layout.projectDirectory.dir("native/build")

// Release signing comes from the environment (CI secrets) or local.properties; never from the repo.
val localProps = Properties().apply {
    val f = rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
fun signingValue(name: String): String? = System.getenv(name) ?: localProps.getProperty(name)
val releaseKeystore = signingValue("PLASTUN_KEYSTORE_FILE")

android {
    namespace = "app.plastun"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "app.plastun"
        minSdk = 26
        targetSdk = 36
        versionCode = (System.getenv("PLASTUN_VERSION_CODE") ?: "1").toInt()
        versionName = System.getenv("PLASTUN_VERSION_NAME") ?: "0.1.0-dev"

        ndk {
            // -Pplastun.abis=x86_64 builds for the emulator test (scripts/e2e.sh).
            val abis = (project.findProperty("plastun.abis") as String?) ?: "arm64-v8a,armeabi-v7a"
            abiFilters += abis.split(',').map { it.trim() }
        }
    }

    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = file(releaseKeystore)
                storePassword = signingValue("PLASTUN_KEYSTORE_PASSWORD")
                keyAlias = signingValue("PLASTUN_KEY_ALIAS")
                keyPassword = signingValue("PLASTUN_KEY_PASSWORD")
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            // No META-INF/version-control-info.textproto (it holds the git commit).
            vcsInfo.include = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
        debug {
            applicationIdSuffix = ".debug"
            vcsInfo.include = false
        }
    }

    sourceSets {
        getByName("main") {
            if (providers.gradleProperty("plastun.igareck").orNull == "true") {
                java.srcDir(rootProject.file("native/igareck"))
                java.srcDir(nativeBuild.dir("igareck/java"))
                assets.directories.add(nativeBuild.dir("igareck/assets").asFile.path)
                jniLibs.directories.add(nativeBuild.dir("igareck/stage/lib").asFile.path)
            }
            // lyrebird executables built by native/build-lyrebird.sh
            jniLibs.directories.add(nativeBuild.dir("jniLibs").asFile.path)
            // Starter resources fetched by scripts/fetch-bundled-resources.sh
            assets.directories.add(rootProject.layout.projectDirectory.dir("build/bundled-assets").asFile.path)
        }
    }

    packaging {
        jniLibs {
            // Native libraries must be extracted to nativeLibraryDir: the app executes liblyrebird.so from there.
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    dependenciesInfo {
        // No Google-encrypted dependency metadata blob in the APK.
        includeInApk = false
        includeInBundle = false
    }
}

dependencies {
    // sing-box, built by native/build-libbox.sh
    implementation(files(nativeBuild.file("libbox.aar")))

    implementation(libs.tor.android)
    implementation(libs.jtorctl)

    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)

    testImplementation(libs.junit)
    testImplementation(libs.json)
}
