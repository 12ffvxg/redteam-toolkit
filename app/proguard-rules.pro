# RedTeam Toolkit ProGuard Rules

# Keep native libraries
-keepclasseswithmembernames class * {
    native <methods>;
}

# Keep JNI classes
-keep class com.ollie.redteam.network.NetworkModule { *; }
-keep class com.ollie.redteam.exploit.ExploitModule { *; }
-keep class com.ollie.redteam.implant.ImplantModule { *; }
-keep class com.ollie.redteam.postexploit.PostExploitModule { *; }
-keep class com.ollie.redteam.crypto.CryptoModule { *; }

# Keep serialization
-keepclassmembers class * {
    @kotlinx.serialization.Serializable *;
}

# Keep Room entities
-keep class com.ollie.redteam.postexploit.** { *; }

# Keep Ktor
-keep class io.ktor.** { *; }
-keep class kotlinx.coroutines.** { *; }
-keep class kotlinx.serialization.** { *; }
-keep class kotlinx.datetime.** { *; }

# Keep OkHttp
-keep class okhttp3.** { *; }
-keep class okio.** { *; }

# Keep BouncyCastle
-keep class org.bouncycastle.** { *; }

# Keep MPAndroidChart
-keep class com.github.mikephil.charting.** { *; }

# Keep Material Components
-keep class com.google.android.material.** { *; }

# Keep Navigation
-keep class androidx.navigation.** { *; }

# Keep Room
-keep class androidx.room.** { *; }
-keep class * extends androidx.room.RoomDatabase { *; }

# Keep Lifecycle
-keep class androidx.lifecycle.** { *; }

# Suppress warnings
-dontwarn org.bouncycastle.**
-dontwarn io.ktor.**
-dontwarn kotlinx.coroutines.**
-dontwarn kotlinx.serialization.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn com.github.mikephil.charting.**