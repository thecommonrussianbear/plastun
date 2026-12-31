# gomobile-generated bindings (sing-box libbox): called from native code via JNI.
-keep class go.** { *; }
-keep class app.plastun.core.libbox.** { *; }

# tor-android / jtorctl
-keep class org.torproject.jni.** { *; }
-keep class net.freehaven.tor.control.** { *; }
-keep class com.igareck.antidpi.PlastunWorker { public static void main(java.lang.String[]); }
