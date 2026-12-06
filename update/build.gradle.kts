plugins {
    id("com.android.library")
}

// AGP 9+ ships built-in Kotlin support; AGP 8.x requires applying kotlin-android explicitly.
if (extensions.findByName("kotlin") == null) {
    apply(plugin = "org.jetbrains.kotlin.android")
}

val resolvedCompileSdk = providers.gradleProperty("jeektools.compileSdk").orNull?.toIntOrNull() ?: 37
val resolvedMinSdk = providers.gradleProperty("jeektools.minSdk").orNull?.toIntOrNull() ?: 31
val resolvedJavaVersion = JavaVersion.toVersion(
    providers.gradleProperty("jeektools.javaVersion").orNull?.toIntOrNull() ?: 17
)

android {
    namespace = "com.jeektools.update"
    compileSdk = resolvedCompileSdk

    defaultConfig {
        minSdk = resolvedMinSdk
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = resolvedJavaVersion
        targetCompatibility = resolvedJavaVersion
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
    testImplementation("org.json:json:20250517")
}
