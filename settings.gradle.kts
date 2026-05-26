// ══════════════════════════════════════════════════════════════════
//  X FOLDER — settings.gradle.kts
//  Gradle Plugin Management & Dependency Resolution
// ══════════════════════════════════════════════════════════════════
pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // SQLCipher Community Edition
        maven { url = uri("https://www.zetetic.net/maven/sqlcipher-for-android/") }
        maven { url = uri("https://jitpack.io") }
    }
}

rootProject.name = "XFolder"
include(":app")
