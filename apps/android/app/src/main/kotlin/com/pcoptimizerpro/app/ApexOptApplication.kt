package com.pcoptimizerpro.app

import android.app.Application
import android.content.pm.PackageManager
import com.pcoptimizerpro.app.adapter.PorterCacheAdapter
import com.pcoptimizerpro.app.adapter.PowerUserAdapterManager
import com.pcoptimizerpro.app.deck.LanDiscoveryManager
import com.pcoptimizerpro.app.deck.LocalNetworkPermissionGate
import com.pcoptimizerpro.app.deck.PairingStore
import com.pcoptimizerpro.app.deck.PcDeckRepository
import com.pcoptimizerpro.app.storage.MediaCleanupEngine
import com.pcoptimizerpro.app.storage.StorageAndAppAuditor
import com.pcoptimizerpro.app.telemetry.BatteryThermalMonitor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class AppContainer(app: Application) {
    val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    val pairingStore = PairingStore(app)
    val storageAuditor = StorageAndAppAuditor(app)
    val mediaCleanupEngine = MediaCleanupEngine(app)
    val telemetryMonitor = BatteryThermalMonitor(app)
    val localNetworkGate = LocalNetworkPermissionGate(app)
    val discoveryManager = LanDiscoveryManager(app)

    val pcDeckRepository = PcDeckRepository(
        permissionGate = localNetworkGate,
        discoveryManager = discoveryManager,
        pairingStore = pairingStore,
        scope = applicationScope,
    )

    val isShizukuOrPorterInstalled: () -> Boolean = {
        val pm = app.packageManager
        listOf("moe.shizuku.privileged.api", "com.porter.privileged.api").any { pkg ->
            runCatching {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                true
            }.getOrDefault(false)
        }
    }

    private val initialPrefs = pairingStore.loadPreferences()

    val powerUserAdapterManager = PowerUserAdapterManager(
        backingAdapter = PorterCacheAdapter(
            // Safe compile-time stub until user installs and binds Shizuku/Porter runtime API.
            commandRunner = { _ -> -1 },
            availableCheck = { false },
            permissionCheck = { false },
        ),
        initiallyEnabled = initialPrefs.powerUserAdapterEnabled,
        initiallyAcceptedDisclosure = initialPrefs.powerUserDisclosureAccepted,
    )
}

class ApexOptApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
