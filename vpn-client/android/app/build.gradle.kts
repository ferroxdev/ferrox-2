plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val androidKeystoreFile = providers.environmentVariable("ANDROID_KEYSTORE_FILE").orNull
val releaseRequested = gradle.startParameter.taskNames.any { task ->
    val name = task.substringAfter(':').lowercase()
    name.contains("release") || name == "build" || name == "assemble" || name == "bundle"
}
if (releaseRequested && androidKeystoreFile.isNullOrBlank()) {
    throw GradleException("ANDROID_KEYSTORE_FILE is required to sign a release APK")
}

android {
    namespace = "dev.ferrox.client"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "dev.ferrox.client"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "0.0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables { useSupportLibrary = true }
    }

    signingConfigs {
        create("release") {
            if (!androidKeystoreFile.isNullOrBlank()) {
                storeFile = file(androidKeystoreFile)
                storePassword = providers.environmentVariable("ANDROID_KEYSTORE_PASSWORD").orNull
                keyAlias = providers.environmentVariable("ANDROID_KEY_ALIAS").orNull
                keyPassword = providers.environmentVariable("ANDROID_KEY_PASSWORD").orNull
            }
            enableV1Signing = true
            enableV2Signing = true
        }
        getByName("debug") {
            enableV1Signing = true
            enableV2Signing = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.getByName("release")
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = false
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

    packaging {
        jniLibs { useLegacyPackaging = true }
        resources { excludes += "/META-INF/{AL2.0,LGPL2.1}" }
    }

    testOptions {
        unitTests.isIncludeAndroidResources = false
    }
}

// The engine binary and JNI shim are cargo artifacts the script drops into src/main/jniLibs;
// nothing in Gradle used to run it, so a plain assembleDebug shipped an APK with no native
// engine at all (every launch failed, TUN and proxy alike). CI runs the same script by hand
// first; the inputs/outputs snapshot makes that pre-run satisfy this task when nothing moved.
val buildEngine = tasks.register<Exec>("buildEngine") {
    val script = rootProject.projectDir.resolve("../android/scripts/build-engine.sh").canonicalFile
    commandLine("sh", script.absolutePath, if (releaseRequested) "release" else "debug")
    // No ANDROID_NDK_HOME override here: sdkComponents throws at configuration time when the
    // NDK lives outside the SDK dir (CI sets the env var), so the script's env/local.properties
    // fallback chain owns discovery.
    val repoRoot = rootProject.projectDir.parentFile.parentFile
    inputs.files(
        fileTree(repoRoot) {
            include(
                "Cargo.toml",
                "Cargo.lock",
                "crates/**",
                "vpn-client/crates/**",
                "vpn-client/android/scripts/build-engine.sh",
            )
            exclude("**/target/**")
        }
    )
    outputs.dir(file("src/main/jniLibs"))
    outputs.dir(file("src/main/assets/geo"))
}
tasks.named("preBuild") { dependsOn(buildEngine) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.navigation:navigation-compose:2.10.2")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("com.google.zxing:core:3.5.4")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("org.yaml:snakeyaml:2.7")
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("androidx.work:work-runtime-ktx:2.12.0")

    debugImplementation("androidx.compose.ui:ui-tooling")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")

    androidTestImplementation(platform("androidx.compose:compose-bom:2026.12.00"))
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}
