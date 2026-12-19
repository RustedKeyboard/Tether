import java.util.Properties

plugins {
    id("com.android.application")
}

val keystoreProps = Properties()
val keystorePropsFile = rootProject.file("keystore.properties")
if (keystorePropsFile.exists()) {
    keystorePropsFile.inputStream().use { keystoreProps.load(it) }
}

fun signingProp(envKey: String, propKey: String): String? {
    val fromEnv = System.getenv(envKey)?.trim()
    if (!fromEnv.isNullOrEmpty()) return fromEnv
    val fromFile = keystoreProps.getProperty(propKey)?.trim()
    return if (fromFile.isNullOrEmpty()) null else fromFile
}

val releaseKeystorePath = signingProp("TETHER_KEYSTORE_PATH", "storeFile")
val releaseKeystorePassword = signingProp("TETHER_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = signingProp("TETHER_KEY_ALIAS", "keyAlias")
val releaseKeyPassword = signingProp("TETHER_KEY_PASSWORD", "keyPassword")
val hasReleaseSigning = !releaseKeystorePath.isNullOrEmpty() &&
    !releaseKeystorePassword.isNullOrEmpty() &&
    !releaseKeyAlias.isNullOrEmpty() &&
    !releaseKeyPassword.isNullOrEmpty()

val appVersionCode = (System.getenv("TETHER_ANDROID_VERSION_CODE")
    ?: project.findProperty("tetherVersionCode")?.toString())
    ?.toIntOrNull() ?: 156
val appVersionName = (System.getenv("TETHER_ANDROID_VERSION_NAME")
    ?: project.findProperty("tetherVersionName")?.toString())
    ?.takeIf { it.isNotBlank() } ?: "1.5.6"

android {
    namespace = "com.tether.agent"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.rustedkeyboard.tether"
        minSdk = 26
        targetSdk = 36
        versionCode = appVersionCode
        versionName = appVersionName

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        viewBinding = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("com.google.android.material:material:1.14.0")
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
