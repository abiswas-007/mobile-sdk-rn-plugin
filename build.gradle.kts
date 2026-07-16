// android/build.gradle.kts
//
// AGP and Kotlin versions are aligned with the host Expo project (SDK 54 →
// AGP 8.11.0, Kotlin 2.1.20) so the composite build can use a single AGP
// classloader. If the host project upgrades, bump these to match.
plugins {
    id("com.android.library") version "8.11.0" apply false
    id("org.jetbrains.kotlin.android") version "2.1.20" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.1.20" apply false
}
