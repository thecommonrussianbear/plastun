pluginManagement {
    repositories {
        google()
        mavenCentral()
        // Fallback for transient Maven Central rate limits (HTTP 429) in CI.
        maven("https://cache-redirector.jetbrains.com/maven-central")
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // Used only after Maven Central fails; artifacts remain the same.
        maven("https://cache-redirector.jetbrains.com/maven-central")
    }
}

rootProject.name = "plastun"
include(":app")
include(":probe")
