# android/argus-fraud-sdk/proguard-rules.pro
# =============================================================================
# Argus Fraud Detection SDK — ProGuard/R8 rules
# =============================================================================
# Applied via consumerProguardFiles so host app inherits these rules automatically.

# =============================================================================
# 1. Keep all public SDK entry points (API surface)
# =============================================================================

# Public singleton SDK object
-keep class com.argus.fraud.sdk.ArgusSDK { *; }

# Public configuration class (host app instantiates directly)
-keep class com.argus.fraud.sdk.config.ArgusConfig { *; }
-keep class com.argus.fraud.sdk.config.ArgusConfig$* { *; }

# Public behavioral tracker (host app uses directly)
-keep class com.argus.fraud.sdk.collectors.BehaviorTracker {
    public *;
}

# Public logger enum (host app passes LogLevel to config)
-keep class com.argus.fraud.sdk.logging.ArgusLogger { *; }
-keep enum  com.argus.fraud.sdk.logging.ArgusLogger$LogLevel { *; }

# Public exception types (host app may catch these)
-keep class com.argus.fraud.sdk.network.RateLimitException { *; }
-keep class com.argus.fraud.sdk.network.ClientException { *; }
-keep class com.argus.fraud.sdk.network.ServerException { *; }

# =============================================================================
# 2. Serialization: keep all @Serializable model classes
# =============================================================================
# kotlinx.serialization requires that data classes and their fields are kept.

-keep @kotlinx.serialization.Serializable class com.argus.fraud.sdk.models.** { *; }
-keepclassmembers class com.argus.fraud.sdk.models.** {
    <fields>;
    <init>(...);
}

# Serialization plugin companion objects
-keepclassmembers class kotlinx.serialization.json.** { *; }
-keepattributes *Annotation*
-keepattributes RuntimeVisibleAnnotations
-keepattributes RuntimeInvisibleAnnotations

# Serialization: keep generated serializers
-keepclasseswithmembers class com.argus.fraud.sdk.models.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# =============================================================================
# 3. Obfuscate internal implementation classes
# =============================================================================
# Internal classes are eligible for renaming and shrinking.
# Specific internal classes worth protecting from over-aggressive removal:

-keep class com.argus.fraud.sdk.security.HmacSigner { *; }
-keep class com.argus.fraud.sdk.security.CryptoManager { *; }

# Detectors must be kept so they are not removed as "unused" by R8
-keep class com.argus.fraud.sdk.detectors.** { *; }

# Collectors similarly
-keep class com.argus.fraud.sdk.collectors.** { *; }

# Session manager
-keep class com.argus.fraud.sdk.session.SessionManager { *; }

# Network components
-keep class com.argus.fraud.sdk.network.** { *; }

# =============================================================================
# 4. OkHttp / OkIO
# =============================================================================

-dontwarn okhttp3.**
-dontwarn okio.**
-keep class okhttp3.** { *; }
-keep interface okhttp3.** { *; }
-keep class okio.** { *; }

# OkHttp: certificate pinning (must not be stripped)
-keepclassmembers class okhttp3.CertificatePinner { *; }

# OkHttp: logging interceptor (conditionally used in debug)
-dontwarn okhttp3.logging.**

# =============================================================================
# 5. Kotlin coroutines
# =============================================================================

-keepclassmembernames class kotlinx.** {
    volatile <fields>;
}
-dontwarn kotlinx.coroutines.**
-keep class kotlinx.coroutines.** { *; }
-keepclassmembers class kotlinx.coroutines.** {
    volatile <fields>;
}

# =============================================================================
# 6. AndroidX Security (EncryptedSharedPreferences / MasterKey)
# =============================================================================

-keep class androidx.security.crypto.** { *; }
-dontwarn androidx.security.crypto.**

# =============================================================================
# 7. Android Keystore / javax.crypto
# =============================================================================

-keep class javax.crypto.** { *; }
-keep class java.security.** { *; }
-dontwarn javax.crypto.**
-dontwarn java.security.**

# =============================================================================
# 8. Prevent obfuscation of reflection-accessed class names used in detectors
# =============================================================================

# Xposed class name is used via Class.forName — must not be renamed
-dontnote de.robv.android.xposed.**
-keep class de.robv.android.xposed.** { *; }

# =============================================================================
# 9. General safety rules
# =============================================================================

# Keep stack traces legible for crash reports
-keepattributes SourceFile,LineNumberTable

# Rename source file in release to reduce attack surface (optional)
-renamesourcefileattribute SourceFile

# Do not warn about missing classes from optional dependencies
-dontwarn com.google.android.gms.**
-dontwarn android.security.keystore.**

# Keep BuildConfig fields referenced in source
-keep class com.argus.fraud.sdk.BuildConfig { *; }
