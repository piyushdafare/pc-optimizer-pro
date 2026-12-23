package com.pcoptimizerpro.app.deck

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat

enum class LocalNetworkAccessState {
    NOT_REQUIRED,
    GRANTED,
    DENIED_RATIONALE_NEEDED,
    DENIED_FALLBACK,
}

/**
 * Pure Kotlin helper for Android 17 (API 37) ACCESS_LOCAL_NETWORK gating.
 * Uses the literal permission string so builds with -PcompileSdkOverride=36 remain compile-safe.
 */
object LocalNetworkPermissionRules {
    const val ANDROID_17_API_LEVEL = 37
    const val PERMISSION_ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

    const val RATIONALE_COPY =
        "PC Deck needs Android 17 Local Network permission solely to discover your Windows PC over " +
            "your private LAN and open an encrypted mTLS 1.3 session. ClearCore never sends LAN data to the cloud."

    const val DENIED_GUIDANCE =
        "Local Network access is denied. Automatic mDNS/UDP discovery is paused. You can re-enable " +
            "Local Network access in App Settings or enter your PC's IP:port manually."

    fun requiresRuntimePermission(sdkInt: Int): Boolean = sdkInt >= ANDROID_17_API_LEVEL

    fun evaluateState(
        sdkInt: Int,
        isPermissionGranted: Boolean,
        shouldShowRationale: Boolean,
    ): LocalNetworkAccessState {
        if (!requiresRuntimePermission(sdkInt)) {
            return LocalNetworkAccessState.NOT_REQUIRED
        }
        if (isPermissionGranted) {
            return LocalNetworkAccessState.GRANTED
        }
        return if (shouldShowRationale) {
            LocalNetworkAccessState.DENIED_RATIONALE_NEEDED
        } else {
            LocalNetworkAccessState.DENIED_FALLBACK
        }
    }
}

class LocalNetworkPermissionGate(private val context: Context) {

    fun isGranted(sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        if (!LocalNetworkPermissionRules.requiresRuntimePermission(sdkInt)) return true
        return ContextCompat.checkSelfPermission(
            context,
            LocalNetworkPermissionRules.PERMISSION_ACCESS_LOCAL_NETWORK,
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun currentState(
        shouldShowRationale: Boolean = false,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): LocalNetworkAccessState {
        return LocalNetworkPermissionRules.evaluateState(
            sdkInt = sdkInt,
            isPermissionGranted = isGranted(sdkInt),
            shouldShowRationale = shouldShowRationale,
        )
    }

    fun appSettingsIntent(): Intent {
        return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
}
