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

// ══════════════════════════════════════════════════════════════════
//  GEÇİCİ CI TEŞHİS KANCASI  (kaldırılacak — teşhis tamamlanınca sil)
//
//  Neden: CI iş günlükleri bu ortamdan indirilemiyor (Azure blob CDN EOF).
//  Bu kanca, derleme BAŞARISIZ olduğunda son çıktıyı + istisna zincirini
//  GitHub Actions iş-akışı komutu (::error::) olarak basar; runner bunu
//  "annotation"a dönüştürür ve REST API üzerinden okunabilir olur.
// ══════════════════════════════════════════════════════════════════
runCatching {
    val capturedOut = StringBuilder()
    val capturedErr = StringBuilder()
    org.gradle.api.logging.Logging.addStandardOutputListener { s -> capturedOut.append(s) }
    org.gradle.api.logging.Logging.addStandardErrorListener { s -> capturedErr.append(s) }
    fun esc(s: String): String = s
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    gradle.buildFinished { result ->
        runCatching {
            if (result.failure != null) {
                val tail = ("---STDERR---\n" + capturedErr + "\n---STDOUT---\n" + capturedOut)
                    .takeLast(30000)
                println("::error title=XFolder-CI-tail::" + esc(tail))
                var t: Throwable? = result.failure
                var depth = 0
                while (t != null && depth < 6) {
                    val body = t.toString() + "\n" +
                        t.stackTrace.take(20).joinToString("\n") { "  at $it" }
                    println("::error title=XFolder-CI-cause-$depth::" + esc(body.take(8000)))
                    t = t.cause
                    depth++
                }
            }
        }
    }
}
