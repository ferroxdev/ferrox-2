-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.**
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class dev.ferrox.client.**$$serializer { *; }
-keepclassmembers class dev.ferrox.client.** { *** Companion; }
-keep class dev.ferrox.client.model.** { *; }
-keep class dev.ferrox.client.data.SubscriptionWorker { *; }
-keep class com.journeyapps.barcodescanner.** { *; }
# JNI entry points resolve by exported symbol name at runtime; R8 renaming them breaks every native call in release builds (spawn/TUN/stop).
-keepclasseswithmembernames class dev.ferrox.client.data.Engine {
    native <methods>;
}
