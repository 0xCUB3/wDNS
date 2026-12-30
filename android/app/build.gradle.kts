plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.wdns.android"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "app.wdns.android"
        // ConnectivityManager.getConnectionOwnerUid, for which app looked a name up.
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        // The ABIs the Rust library is built for.
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    buildFeatures {
        compose = true
    }
    sourceSets["main"].assets.directories.add(layout.buildDirectory.dir("generated/catalog").get().asFile.path)
}

dependencies {
    val compose = platform("androidx.compose:compose-bom:2026.09.00")
    implementation(compose)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.13.0")
}

// The JNI library, built from core/android with cargo-ndk.
val rustLibrary = tasks.register<Exec>("rustLibrary") {
    val core = rootProject.file("../core")
    workingDir = core
    inputs.dir(core.resolve("src"))
    inputs.dir(core.resolve("daemon/src"))
    inputs.dir(core.resolve("android/src"))
    outputs.dir(file("src/main/jniLibs"))
    val ndk = androidComponents.sdkComponents.ndkDirectory
    doFirst { environment("ANDROID_NDK_HOME", ndk.get().asFile.path) }
    commandLine(
        "rustup", "run", providers.gradleProperty("wdns.rust").get(), "cargo", "ndk",
        "-t", "arm64-v8a", "-t", "x86_64", "-P", "29",
        "-o", file("src/main/jniLibs").path, "build", "--release", "-p", "wdns-android",
    )
}

// The list catalog and license texts, from catalog/ as the other apps use them.
val catalog = tasks.register<Copy>("catalog") {
    from(rootProject.file("../catalog")) {
        include("dns-lists.json", "licenses/**")
    }
    into(layout.buildDirectory.dir("generated/catalog"))
}

tasks.named("preBuild") { dependsOn(rustLibrary, catalog) }
