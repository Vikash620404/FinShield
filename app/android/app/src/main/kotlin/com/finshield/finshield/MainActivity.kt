package com.finshield.finshield

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File

// FlutterFragmentActivity: required by local_auth for the system biometric prompt.
class MainActivity : FlutterFragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block screenshots, screen recording and the recent-apps preview (card data on screen).
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "finshield/device_security")
            .setMethodCallHandler { call, result ->
                if (call.method == "check") result.success(check()) else result.notImplemented()
            }
    }

    /** Signals for the Security Center score. Heuristics: a determined attacker can hide root. */
    private fun check(): Map<String, Any> {
        val rootReasons = mutableListOf<String>()
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su", "/data/adb/magisk",
        )
        suPaths.filter { File(it).exists() }.forEach { rootReasons.add("found $it") }
        if (Build.TAGS?.contains("test-keys") == true) rootReasons.add("system signed with test-keys")

        val emulatorReasons = mutableListOf<String>()
        val fp = Build.FINGERPRINT ?: ""
        if (fp.startsWith("generic") || fp.contains("emulator") || fp.contains("sdk_gphone")) emulatorReasons.add("fingerprint $fp")
        if ((Build.HARDWARE ?: "").contains("ranchu") || (Build.HARDWARE ?: "").contains("goldfish")) {
            emulatorReasons.add("hardware ${Build.HARDWARE}")
        }
        if ((Build.PRODUCT ?: "").contains("sdk")) emulatorReasons.add("product ${Build.PRODUCT}")

        val keyguard = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return mapOf(
            "platform" to "android",
            "rooted" to rootReasons.isNotEmpty(),
            "rootReasons" to rootReasons,
            "emulator" to emulatorReasons.isNotEmpty(),
            "emulatorReasons" to emulatorReasons,
            "deviceSecure" to keyguard.isDeviceSecure,
            "screenCaptureBlocked" to true,
            "sdk" to Build.VERSION.SDK_INT,
            "model" to "${Build.MANUFACTURER} ${Build.MODEL}",
        )
    }
}
