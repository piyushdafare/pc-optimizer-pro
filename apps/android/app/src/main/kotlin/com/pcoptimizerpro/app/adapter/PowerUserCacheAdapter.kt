package com.pcoptimizerpro.app.adapter

/**
 * Result of an optional, explicitly opted-in cache trim action.
 */
sealed class CacheTrimResult {
    data class Success(val requestedBytes: Long, val adapterName: String) : CacheTrimResult()
    data class Unavailable(val reason: String) : CacheTrimResult()
    data class Rejected(val reason: String) : CacheTrimResult()
}

data class AdapterStatus(
    val name: String,
    val isInstalled: Boolean,
    val isBinderReady: Boolean,
    val hasPermission: Boolean,
    val disclosureAccepted: Boolean,
    val featureEnabled: Boolean,
)

/**
 * Strictly typed optional power-user cache adapter contract.
 * Exposes ONLY fixed cache trim (`pm trim-caches <bytes>`) — zero arbitrary shell execution.
 */
interface PowerUserCacheAdapter {
    val adapterName: String
    fun isAvailable(): Boolean
    fun hasPermission(): Boolean
    fun requestPermission()
    fun trimSystemCaches(targetBytes: Long): CacheTrimResult
}

/**
 * Safe default adapter used when Shizuku/Porter is disabled, not installed, or unapproved.
 */
class UnavailableAdapter(
    private val reason: String = "Optional Shizuku/Porter cache adapter is disabled or not installed.",
) : PowerUserCacheAdapter {
    override val adapterName: String = "Unavailable"
    override fun isAvailable(): Boolean = false
    override fun hasPermission(): Boolean = false
    override fun requestPermission() = Unit
    override fun trimSystemCaches(targetBytes: Long): CacheTrimResult {
        if (targetBytes <= 0L) {
            return CacheTrimResult.Rejected("targetBytes must be greater than zero.")
        }
        return CacheTrimResult.Unavailable(reason)
    }
}

/**
 * Fixed-action Shizuku / Porter adapter stub.
 * Invokes only the typed command array `["pm", "trim-caches", "<bytes>"]` with zero shell string interpolation.
 * Actual binder dispatch activates cleanly only when Shizuku/Porter runtime libraries are present and user-approved.
 */
class PorterCacheAdapter(
    private val commandRunner: (Array<String>) -> Int,
    private val availableCheck: () -> Boolean,
    private val permissionCheck: () -> Boolean,
    private val permissionRequester: () -> Unit = {},
) : PowerUserCacheAdapter {

    override val adapterName: String = "Shizuku / Porter (Fixed Cache Trim)"

    override fun isAvailable(): Boolean = availableCheck()

    override fun hasPermission(): Boolean = permissionCheck()

    override fun requestPermission() = permissionRequester()

    override fun trimSystemCaches(targetBytes: Long): CacheTrimResult {
        if (targetBytes <= 0L) {
            return CacheTrimResult.Rejected("targetBytes must be strictly positive.")
        }
        if (targetBytes > MAX_TRIM_REQUEST_BYTES) {
            return CacheTrimResult.Rejected("targetBytes exceeds safe ceiling of 64 GiB.")
        }
        if (!isAvailable()) {
            return CacheTrimResult.Unavailable("Shizuku/Porter service is not running.")
        }
        if (!hasPermission()) {
            return CacheTrimResult.Unavailable("Shizuku/Porter permission has not been granted.")
        }

        // Fixed argv array — never passes user input through a shell interpreter.
        val fixedCommand = arrayOf("pm", "trim-caches", targetBytes.toString())
        val exitCode = runCatching { commandRunner(fixedCommand) }.getOrElse { error ->
            return CacheTrimResult.Unavailable("Adapter execution failed: ${error.message ?: "unknown"}")
        }
        return if (exitCode == 0) {
            CacheTrimResult.Success(requestedBytes = targetBytes, adapterName = adapterName)
        } else {
            CacheTrimResult.Rejected("pm trim-caches returned non-zero exit code $exitCode.")
        }
    }

    companion object {
        const val MAX_TRIM_REQUEST_BYTES: Long = 64L * 1024L * 1024L * 1024L
        const val DEFAULT_TRIM_TARGET_BYTES: Long = 2L * 1024L * 1024L * 1024L
        const val DISCLOSURE_TEXT: String =
            "Optional Power-User Mode invokes Shizuku/Porter solely to run Android's fixed " +
                "'pm trim-caches <bytes>' command. It never executes arbitrary commands, never modifies " +
                "system partitions, and remains completely disabled unless you explicitly opt in."
    }
}

/**
 * Coordinates the explicit opt-in gate (disabled by default!) around PowerUserCacheAdapter.
 */
class PowerUserAdapterManager(
    private val backingAdapter: PowerUserCacheAdapter = UnavailableAdapter(),
    initiallyEnabled: Boolean = false,
    initiallyAcceptedDisclosure: Boolean = false,
) {
    var featureEnabled: Boolean = initiallyEnabled
        private set

    var disclosureAccepted: Boolean = initiallyAcceptedDisclosure
        private set

    fun setOptInEnabled(enabled: Boolean, userAcceptedDisclosure: Boolean) {
        if (enabled && !userAcceptedDisclosure) {
            featureEnabled = false
            disclosureAccepted = false
            return
        }
        disclosureAccepted = userAcceptedDisclosure
        featureEnabled = enabled
    }

    fun status(installedCheck: Boolean): AdapterStatus = AdapterStatus(
        name = if (featureEnabled) backingAdapter.adapterName else "Disabled (Opt-In Off)",
        isInstalled = installedCheck,
        isBinderReady = backingAdapter.isAvailable(),
        hasPermission = backingAdapter.hasPermission(),
        disclosureAccepted = disclosureAccepted,
        featureEnabled = featureEnabled,
    )

    fun trimSystemCaches(targetBytes: Long): CacheTrimResult {
        if (targetBytes <= 0L) {
            return CacheTrimResult.Rejected("targetBytes must be strictly positive.")
        }
        if (!featureEnabled || !disclosureAccepted) {
            return CacheTrimResult.Unavailable(
                "Optional Shizuku/Porter adapter is disabled by default. Enable it in Settings after reviewing the disclosure.",
            )
        }
        return backingAdapter.trimSystemCaches(targetBytes)
    }

    fun requestPermissionIfEnabled() {
        if (featureEnabled && disclosureAccepted && backingAdapter.isAvailable()) {
            backingAdapter.requestPermission()
        }
    }
}
