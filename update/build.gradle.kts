plugins {
    id("com.android.library")
}

val resolvedCompileSdk = providers.gradleProperty("jeektools.compileSdk").orNull?.toIntOrNull() ?: 37
val resolvedMinSdk = providers.gradleProperty("jeektools.minSdk").orNull?.toIntOrNull() ?: 31

android {
    namespace = "com.jeektools.update"
    compileSdk = resolvedCompileSdk

    defaultConfig {
        minSdk = resolvedMinSdk
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
    testImplementation("org.json:json:20250517")
}
