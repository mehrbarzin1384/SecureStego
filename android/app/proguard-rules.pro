-keepclassmembers class com.securestego.studio.MainActivity$AndroidBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.jcajce.provider.** { *; }
