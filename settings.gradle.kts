pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}
rootProject.name = "android-redteam"
include(":app")
include(":core:network")
include(":core:exploit")
include(":core:implant")
include(":core:postexploit")
include(":core:crypto")
include(":native:scanner")
include(":native:mitm")