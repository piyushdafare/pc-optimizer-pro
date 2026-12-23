# Keep Mozilla UniFFI generated bindings and JNA runtime symbols
-keep class uniffi.** { *; }
-keep class com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-keepclassmembers class * extends com.sun.jna.Structure {
    *;
}
-keepclassmembers class * implements com.sun.jna.Library {
    *;
}

# Keep kotlinx.serialization runtime helpers
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep @kotlinx.serialization.Serializable class com.pcoptimizerpro.app.** { *; }
-keepclassmembers class com.pcoptimizerpro.app.** {
    *** Companion;
}
-keepclasseswithmembers class com.pcoptimizerpro.app.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.pcoptimizerpro.app.**$$serializer { *; }

# Keep optional Shizuku / Porter adapter classes invoked via reflection
-keep class com.pcoptimizerpro.app.adapter.** { *; }
-dontwarn rikka.shizuku.**
