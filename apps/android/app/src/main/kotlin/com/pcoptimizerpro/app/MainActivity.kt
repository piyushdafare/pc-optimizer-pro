package com.pcoptimizerpro.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.DesktopWindows
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import com.pcoptimizerpro.app.deck.LocalNetworkPermissionRules
import com.pcoptimizerpro.app.storage.MediaSource
import com.pcoptimizerpro.app.storage.ScannableMediaFile
import com.pcoptimizerpro.app.ui.screens.BatteryThermalScreen
import com.pcoptimizerpro.app.ui.screens.MediaCleanupScreen
import com.pcoptimizerpro.app.ui.screens.OverviewScreen
import com.pcoptimizerpro.app.ui.screens.PairingSheet
import com.pcoptimizerpro.app.ui.screens.PcDeckScreen
import com.pcoptimizerpro.app.ui.screens.PorterDisclosureDialog
import com.pcoptimizerpro.app.ui.screens.SettingsSheet
import com.pcoptimizerpro.app.ui.screens.StorageAuditorScreen
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.ApexOptTheme
import com.pcoptimizerpro.app.ui.viewmodel.ApexOptViewModel

private data class NavTab(
    val label: String,
    val icon: ImageVector,
)

private val APP_TABS = listOf(
    NavTab("Overview", Icons.Rounded.Dashboard),
    NavTab("Storage", Icons.Rounded.Storage),
    NavTab("Media", Icons.Rounded.PhotoLibrary),
    NavTab("Battery", Icons.Rounded.BatteryChargingFull),
    NavTab("PC Deck", Icons.Rounded.DesktopWindows),
)

class MainActivity : ComponentActivity() {

    private val viewModel: ApexOptViewModel by viewModels {
        ApexOptViewModel.Factory((application as ApexOptApplication).container)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val uiState by viewModel.uiState.collectAsState()
            val deckState by viewModel.deckState.collectAsState()

            ApexOptTheme(
                themeMode = uiState.preferences.themeMode,
                dynamicColor = uiState.preferences.dynamicColorEnabled,
            ) {
                ApexOptRootApp(
                    activity = this,
                    viewModel = viewModel,
                    uiState = uiState,
                    deckState = deckState,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.deckRepository.refreshPermissionState(
            shouldShowRationale = shouldShowLocalNetworkRationale(),
        )
    }

    private fun shouldShowLocalNetworkRationale(): Boolean {
        return Build.VERSION.SDK_INT >= LocalNetworkPermissionRules.ANDROID_17_API_LEVEL &&
            ActivityCompat.shouldShowRequestPermissionRationale(
                this,
                LocalNetworkPermissionRules.PERMISSION_ACCESS_LOCAL_NETWORK,
            )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ApexOptRootApp(
    activity: ComponentActivity,
    viewModel: ApexOptViewModel,
    uiState: com.pcoptimizerpro.app.ui.viewmodel.MainUiState,
    deckState: com.pcoptimizerpro.app.deck.PcDeckState,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var pendingDeleteFiles by remember { mutableStateOf<List<ScannableMediaFile>>(emptyList()) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(uiState.statusBanner) {
        val msg = uiState.statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    val mediaStoreDeleteLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartIntentSenderForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK && pendingDeleteFiles.isNotEmpty()) {
            viewModel.onMediaStoreDeleteConfirmed(pendingDeleteFiles)
        }
        pendingDeleteFiles = emptyList()
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = 100),
    ) { uris ->
        viewModel.scanPickedMedia(uris)
    }

    val safTreeLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { treeUri ->
        if (treeUri != null) {
            runCatching {
                activity.contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
            viewModel.scanSafFolder(treeUri)
        }
    }

    val localNetworkPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val rationale = Build.VERSION.SDK_INT >= LocalNetworkPermissionRules.ANDROID_17_API_LEVEL &&
            ActivityCompat.shouldShowRequestPermissionRationale(
                activity,
                LocalNetworkPermissionRules.PERMISSION_ACCESS_LOCAL_NETWORK,
            )
        viewModel.deckRepository.refreshPermissionState(shouldShowRationale = rationale)
        if (granted) {
            viewModel.deckRepository.startDiscovery()
        }
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val msg = if (granted) {
            "Camera permission granted. Point at your PC pairing QR or paste the apexopt:// URI."
        } else {
            "Camera permission denied. Paste the apexopt:// pairing URI or enter IP:port and pin manually."
        }
        viewModel.deckRepository.clearMessages()
        android.widget.Toast.makeText(activity, msg, android.widget.Toast.LENGTH_LONG).show()
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Bolt,
                            contentDescription = null,
                            tint = AccentBlue,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "PC Optimizer Pro",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { viewModel.setShowSettingsSheet(true) }) {
                        Icon(
                            imageVector = Icons.Rounded.Settings,
                            contentDescription = "Settings",
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                ),
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                APP_TABS.forEachIndexed { index, tab ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (selectedTab) {
                0 -> OverviewScreen(
                    uiState = uiState,
                    deckState = deckState,
                    onNavigateTab = { selectedTab = it },
                    onRefreshAudit = { viewModel.refreshStorageAudit() },
                )
                1 -> StorageAuditorScreen(
                    uiState = uiState,
                    onRefresh = { viewModel.refreshStorageAudit() },
                    onSelectThreshold = { viewModel.setDormantThreshold(it) },
                    onOpenUsageAccessSettings = {
                        activity.startActivity(viewModel.storageAuditor.usageAccessSettingsIntent())
                    },
                    onOpenAppInfo = { pkg ->
                        activity.startActivity(viewModel.storageAuditor.openAppDetailsIntent(pkg))
                    },
                )
                2 -> MediaCleanupScreen(
                    uiState = uiState,
                    onScanMediaStore = { viewModel.scanMediaStore() },
                    onLaunchPhotoPicker = {
                        photoPickerLauncher.launch(
                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo),
                        )
                    },
                    onLaunchSafTree = { safTreeLauncher.launch(null) },
                    onToggleFile = { viewModel.toggleFileSelection(it) },
                    onDeleteSelected = {
                        val selected = viewModel.selectedFiles()
                        val hasMediaStore = selected.any { it.source == MediaSource.MEDIA_STORE }
                        val hasSaf = selected.any { it.source == MediaSource.SAF_TREE }
                        if (hasSaf) {
                            viewModel.deleteSelectedSafFiles()
                        }
                        if (hasMediaStore) {
                            val (pendingIntent, files) = viewModel.prepareMediaStoreDelete()
                            if (pendingIntent != null) {
                                pendingDeleteFiles = files
                                mediaStoreDeleteLauncher.launch(
                                    IntentSenderRequest.Builder(pendingIntent.intentSender).build(),
                                )
                            }
                        }
                    },
                )
                3 -> BatteryThermalScreen(uiState = uiState)
                4 -> PcDeckScreen(
                    deckState = deckState,
                    onRequestLocalNetworkPermission = {
                        if (LocalNetworkPermissionRules.requiresRuntimePermission(Build.VERSION.SDK_INT)) {
                            localNetworkPermissionLauncher.launch(
                                LocalNetworkPermissionRules.PERMISSION_ACCESS_LOCAL_NETWORK,
                            )
                        } else {
                            viewModel.deckRepository.startDiscovery()
                        }
                    },
                    onOpenAppSettings = {
                        activity.startActivity(viewModel.localNetworkGate.appSettingsIntent())
                    },
                    onStartDiscovery = { viewModel.deckRepository.startDiscovery() },
                    onStopDiscovery = { viewModel.deckRepository.stopDiscovery() },
                    onOpenPairingSheet = { viewModel.setShowPairingSheet(true) },
                    onConnectPinned = { viewModel.deckRepository.connectToPinnedPeer(it) },
                    onRemovePinned = { viewModel.deckRepository.removePinnedPeer(it) },
                    onDisconnect = { viewModel.deckRepository.disconnect() },
                    onSelectPowerProfile = { viewModel.deckRepository.setPowerProfile(it) },
                    onPreviewMaintenance = { viewModel.deckRepository.previewMaintenance() },
                    onRunMaintenance = {
                        val ids = deckState.maintenancePreview.map { it.id }
                        viewModel.deckRepository.runMaintenance(ids)
                    },
                    onFetchProcesses = { viewModel.deckRepository.fetchProcesses() },
                    onLockPc = { viewModel.deckRepository.lockPc() },
                    onSleepPc = { viewModel.deckRepository.sleepPc() },
                )
            }
        }
    }

    if (uiState.showPairingSheet) {
        PairingSheet(
            deckState = deckState,
            onDismiss = { viewModel.setShowPairingSheet(false) },
            onRequestCameraForQr = {
                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            },
            onSubmitPairingUri = { uri -> viewModel.deckRepository.preparePairingFromUri(uri) },
            onSubmitManual = { host, pin -> viewModel.deckRepository.preparePairingFromManual(host, pin) },
            onConfirmSas = { viewModel.deckRepository.confirmPendingSasAndConnect() },
            onCancelSas = { viewModel.deckRepository.clearPendingSas() },
        )
    }

    if (uiState.showSettingsSheet) {
        SettingsSheet(
            uiState = uiState,
            onDismiss = { viewModel.setShowSettingsSheet(false) },
            onSelectTheme = { viewModel.setThemeMode(it) },
            onToggleDynamicColor = { viewModel.setDynamicColor(it) },
            onRequestPorterToggle = { viewModel.requestPorterOptInToggle(it) },
            onRunOptionalCacheTrim = { viewModel.runOptionalCacheTrim() },
        )
    }

    if (uiState.showPorterDisclosureDialog) {
        PorterDisclosureDialog(
            onAccept = { viewModel.confirmPorterDisclosure() },
            onDismiss = { viewModel.dismissPorterDisclosure() },
        )
    }
}
