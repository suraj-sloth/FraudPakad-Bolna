plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Firebase settings for push alerts, read from google-services.json (Firebase console → Project settings →
// your Android app). The file is gitignored: CI writes it from the GOOGLE_SERVICES_JSON secret. Without it
// the app still builds and works, just without push alerts. We read it here instead of using the
// google-services plugin, so the build needs no extra plugin.
val packageId = "ai.fraudpakad.callerid"
val firebaseValues: Map<String, String> = file("google-services.json").let { f ->
    if (!f.exists()) return@let emptyMap()
    @Suppress("UNCHECKED_CAST")
    val json = groovy.json.JsonSlurper().parse(f) as Map<String, Any?>
    @Suppress("UNCHECKED_CAST")
    val project = json["project_info"] as Map<String, Any?>
    @Suppress("UNCHECKED_CAST")
    val client = (json["client"] as List<Map<String, Any?>>).first {
        val info = it["client_info"] as Map<String, Any?>
        (info["android_client_info"] as Map<String, Any?>)["package_name"] == packageId
    }
    @Suppress("UNCHECKED_CAST")
    mapOf(
        "google_app_id" to (client["client_info"] as Map<String, Any?>)["mobilesdk_app_id"].toString(),
        "google_api_key" to ((client["api_key"] as List<Map<String, Any?>>).first()["current_key"]).toString(),
        "gcm_defaultSenderId" to project["project_number"].toString(),
        "project_id" to project["project_id"].toString(),
    )
}
// The FraudPakad server the app talks to; CI passes it in (repo variable FRAUDPAKAD_SERVER).
val serverUrl = (System.getenv("FRAUDPAKAD_SERVER") ?: findProperty("fraudpakadServer")?.toString() ?: "").trimEnd('/')

android {
    namespace = packageId
    compileSdk = 35

    defaultConfig {
        applicationId = packageId
        minSdk = 29 // call screening with the caller's number: Android 10+
        targetSdk = 35
        versionCode = 2
        versionName = "0.2"
        buildConfigField("String", "SERVER_URL", "\"$serverUrl\"")
        buildConfigField("boolean", "PUSH_CONFIGURED", firebaseValues.isNotEmpty().toString())
        firebaseValues.forEach { (name, value) -> resValue("string", name, value) }
    }

    buildFeatures {
        buildConfig = true
    }
    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(platform("com.google.firebase:firebase-bom:33.7.0"))
    implementation("com.google.firebase:firebase-messaging")
}
