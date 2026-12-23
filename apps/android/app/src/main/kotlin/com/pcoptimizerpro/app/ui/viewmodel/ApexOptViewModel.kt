package com.pcoptimizerpro.app.ui.viewmodel

import android.app.PendingIntent
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.pcoptimizerpro.app.AppContainer
import com.pcoptimizerpro.app.adapter.AdapterStatus
import com.pcoptimizerpro.app.adapter.CacheTrimResult
import com.pcoptimizerpro.app.adapter.PorterCacheAdapter
import com.pcoptimizerpro.app.core.HealthScoreResult
import com.pcoptimizerpro.app.core.OptCoreBridge
import com.pcoptimizerpro.app.deck.AppPreferencesState
import com.pcoptimizerpro.app.deck.CleanupHistoryEntry
import com.pcoptimizerpro.app.deck.PcDeckState
import com.pcoptimizerpro.app.storage.AuditedAppEntry
import com.pcoptimizerpro.app.storage.MediaScanSummary
import com.pcoptimizerpro.app.storage.MediaSource
import com.pcoptimizerpro.app.storage.ScannableMediaFile
import com.pcoptimizerpro.app.storage.StorageAuditReport
import com.pcoptimizerpro.app.telemetry.DeviceTelemetrySnapshot
import com.pcoptimizerpro.app.ui.theme.ThemeMode
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class MainUiState(
    val preferences: AppPreferencesState = AppPreferencesState(),
    val healthScore: HealthScoreResult = HealthScoreResult(
        score = 92,
        grade = "A",
        summary = "Run a storage audit for a full device score.",
        deductions = emptyList(),
    ),
    val telemetry: DeviceTelemetrySnapshot? = null,
    val storageReport: StorageAuditReport? = null,
    val isScanningStorage: Boolean = false,
    val dormantThresholdDays: Int = 60,
    val dormantApps: List<AuditedAppEntry> = emptyList(),
    val mediaSummary: MediaScanSummary? = null,
    val isScanningMedia: Boolean = false,
    val selectedForDeletion: Set<String> = emptySet(),
    val cleanupHistory: List<CleanupHistoryEntry> = emptyList(),
    val adapterStatus: AdapterStatus? = null,
    val statusBanner: String? = null,
    val showPairingSheet: Boolean = false,
    val showSettingsSheet: Boolean = false,
    val showPorterDisclosureDialog: Boolean = false,
)

class ApexOptViewModel(private val container: AppContainer) : ViewModel() {

    private val _uiState = MutableStateFlow(
        MainUiState(
            preferences = container.pairingStore.loadPreferences(),
            cleanupHistory = container.pairingStore.loadCleanupHistory(),
            adapterStatus = container.powerUserAdapterManager.status(container.isShizukuOrPorterInstalled()),
        ),
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    val deckState: StateFlow<PcDeckState> = container.pcDeckRepository.state

    val storageAuditor get() = container.storageAuditor
    val localNetworkGate get() = container.localNetworkGate
    val deckRepository get() = container.pcDeckRepository

    init {
        startTelemetryPolling()
        refreshStorageAudit()
    }

    private fun startTelemetryPolling() {
        viewModelScope.launch(Dispatchers.Default) {
            while (isActive) {
                val snap = container.telemetryMonitor.capture()
                _uiState.value = _uiState.value.copy(telemetry = snap)
                recomputeHealthScore()
                delay(2_000L)
            }
        }
    }

    fun refreshStorageAudit() {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isScanningStorage = true)
            val report = container.storageAuditor.runAudit(_uiState.value.dormantThresholdDays)
            val dormant = container.storageAuditor.filterDormantApps(
                report.apps,
                _uiState.value.dormantThresholdDays,
            )
            _uiState.value = _uiState.value.copy(
                storageReport = report,
                dormantApps = dormant,
                isScanningStorage = false,
            )
            recomputeHealthScore()
        }
    }

    fun setDormantThreshold(days: Int) {
        val report = _uiState.value.storageReport
        val dormant = if (report != null) {
            container.storageAuditor.filterDormantApps(report.apps, days)
        } else {
            emptyList()
        }
        _uiState.value = _uiState.value.copy(
            dormantThresholdDays = days,
            dormantApps = dormant,
        )
        recomputeHealthScore()
    }

    fun scanMediaStore() {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isScanningMedia = true, statusBanner = null)
            val summary = container.mediaCleanupEngine.scanMediaStore()
            val preselected = summary.duplicateGroups
                .flatMap { group -> group.files.drop(1).map { it.id } }
                .toSet()
            _uiState.value = _uiState.value.copy(
                mediaSummary = summary,
                selectedForDeletion = preselected,
                isScanningMedia = false,
                statusBanner = "Scanned ${summary.scannedCount} media file(s); found ${summary.duplicateGroups.size} duplicate group(s).",
            )
        }
    }

    fun scanPickedMedia(uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isScanningMedia = true, statusBanner = null)
            val summary = container.mediaCleanupEngine.scanSelectedUris(uris, MediaSource.PHOTO_PICKER)
            val preselected = summary.duplicateGroups
                .flatMap { group -> group.files.drop(1).map { it.id } }
                .toSet()
            _uiState.value = _uiState.value.copy(
                mediaSummary = summary,
                selectedForDeletion = preselected,
                isScanningMedia = false,
                statusBanner = "Analyzed ${summary.scannedCount} selected item(s) via Android Photo Picker.",
            )
        }
    }

    fun scanSafFolder(treeUri: Uri) {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isScanningMedia = true, statusBanner = null)
            val summary = container.mediaCleanupEngine.scanSafTree(treeUri)
            val preselected = summary.duplicateGroups
                .flatMap { group -> group.files.drop(1).map { it.id } }
                .toSet()
            _uiState.value = _uiState.value.copy(
                mediaSummary = summary,
                selectedForDeletion = preselected,
                isScanningMedia = false,
                statusBanner = "Scanned ${summary.scannedCount} file(s) inside selected folder (SAF).",
            )
        }
    }

    fun toggleFileSelection(fileId: String) {
        val current = _uiState.value.selectedForDeletion.toMutableSet()
        if (!current.add(fileId)) current.remove(fileId)
        _uiState.value = _uiState.value.copy(selectedForDeletion = current)
    }

    fun selectedFiles(): List<ScannableMediaFile> {
        val summary = _uiState.value.mediaSummary ?: return emptyList()
        val selected = _uiState.value.selectedForDeletion
        val allFiles = LinkedHashMap<String, ScannableMediaFile>()
        summary.duplicateGroups.forEach { group ->
            group.files.forEach { allFiles[it.id] = it }
        }
        summary.largeFiles.forEach { allFiles[it.id] = it }
        return selected.mapNotNull { allFiles[it] }
    }

    fun prepareMediaStoreDelete(): Pair<PendingIntent?, List<ScannableMediaFile>> {
        val files = selectedFiles().filter { it.source == MediaSource.MEDIA_STORE }
        val intent = container.mediaCleanupEngine.createMediaStoreDeleteRequest(files)
        return intent to files
    }

    fun onMediaStoreDeleteConfirmed(deletedFiles: List<ScannableMediaFile>) {
        val reclaimed = deletedFiles.sumOf { it.sizeBytes }
        recordCleanup("MediaStore Delete Request", deletedFiles.size, reclaimed)
        scanMediaStore()
    }

    fun deleteSelectedSafFiles() {
        val safFiles = selectedFiles().filter { it.source == MediaSource.SAF_TREE }
        if (safFiles.isEmpty()) return
        viewModelScope.launch {
            val (count, bytes) = container.mediaCleanupEngine.deleteSafFiles(safFiles)
            recordCleanup("SAF Folder Cleanup", count, bytes)
            _uiState.value = _uiState.value.copy(
                statusBanner = "Removed $count file(s) via Storage Access Framework.",
                selectedForDeletion = emptySet(),
            )
        }
    }

    private fun recordCleanup(sourceLabel: String, count: Int, bytes: Long) {
        if (count <= 0) return
        val entry = CleanupHistoryEntry(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            sourceLabel = sourceLabel,
            filesDeleted = count,
            bytesReclaimed = bytes,
        )
        container.pairingStore.appendCleanupHistory(entry)
        _uiState.value = _uiState.value.copy(
            cleanupHistory = container.pairingStore.loadCleanupHistory(),
        )
    }

    fun runOptionalCacheTrim() {
        val result = container.powerUserAdapterManager.trimSystemCaches(
            PorterCacheAdapter.DEFAULT_TRIM_TARGET_BYTES,
        )
        val message = when (result) {
            is CacheTrimResult.Success ->
                "Cache trim requested via ${result.adapterName}."
            is CacheTrimResult.Unavailable -> result.reason
            is CacheTrimResult.Rejected -> result.reason
        }
        _uiState.value = _uiState.value.copy(statusBanner = message)
    }

    fun setThemeMode(mode: ThemeMode) {
        val updated = _uiState.value.preferences.copy(themeModeName = mode.name)
        container.pairingStore.savePreferences(updated)
        _uiState.value = _uiState.value.copy(preferences = updated)
    }

    fun setDynamicColor(enabled: Boolean) {
        val updated = _uiState.value.preferences.copy(dynamicColorEnabled = enabled)
        container.pairingStore.savePreferences(updated)
        _uiState.value = _uiState.value.copy(preferences = updated)
    }

    fun requestPorterOptInToggle(enable: Boolean) {
        if (enable) {
            _uiState.value = _uiState.value.copy(showPorterDisclosureDialog = true)
        } else {
            container.powerUserAdapterManager.setOptInEnabled(enabled = false, userAcceptedDisclosure = false)
            val updated = _uiState.value.preferences.copy(
                powerUserAdapterEnabled = false,
                powerUserDisclosureAccepted = false,
            )
            container.pairingStore.savePreferences(updated)
            _uiState.value = _uiState.value.copy(
                preferences = updated,
                adapterStatus = container.powerUserAdapterManager.status(container.isShizukuOrPorterInstalled()),
                statusBanner = "Optional Shizuku/Porter adapter disabled.",
            )
        }
    }

    fun confirmPorterDisclosure() {
        container.powerUserAdapterManager.setOptInEnabled(enabled = true, userAcceptedDisclosure = true)
        val updated = _uiState.value.preferences.copy(
            powerUserAdapterEnabled = true,
            powerUserDisclosureAccepted = true,
        )
        container.pairingStore.savePreferences(updated)
        _uiState.value = _uiState.value.copy(
            preferences = updated,
            showPorterDisclosureDialog = false,
            adapterStatus = container.powerUserAdapterManager.status(container.isShizukuOrPorterInstalled()),
            statusBanner = "Optional Shizuku/Porter cache adapter enabled (fixed pm trim-caches only).",
        )
    }

    fun dismissPorterDisclosure() {
        _uiState.value = _uiState.value.copy(showPorterDisclosureDialog = false)
    }

    fun setShowPairingSheet(show: Boolean) {
        _uiState.value = _uiState.value.copy(showPairingSheet = show)
        if (!show) {
            container.pcDeckRepository.clearPendingSas()
        }
    }

    fun setShowSettingsSheet(show: Boolean) {
        _uiState.value = _uiState.value.copy(
            showSettingsSheet = show,
            adapterStatus = container.powerUserAdapterManager.status(container.isShizukuOrPorterInstalled()),
        )
    }

    fun clearBanner() {
        _uiState.value = _uiState.value.copy(statusBanner = null)
    }

    private fun recomputeHealthScore() {
        val report = _uiState.value.storageReport
        val tele = _uiState.value.telemetry
        val freePct = report?.volume?.freePercent ?: 45f
        val cacheRatio = if (report != null && report.volume.totalBytes > 0L) {
            (report.volume.totalCacheBytes.toFloat() / report.volume.totalBytes.toFloat()) * 100f
        } else {
            0f
        }
        val score = OptCoreBridge.computeHealthScore(
            storageFreePct = freePct,
            thermalStatus = tele?.thermalStatus ?: 0,
            batteryTempC = tele?.battery?.temperatureC ?: 30f,
            cacheRatioPct = cacheRatio,
            dormantAppCount = _uiState.value.dormantApps.size,
        )
        _uiState.value = _uiState.value.copy(healthScore = score)
    }

    override fun onCleared() {
        container.pcDeckRepository.stopDiscovery()
        container.pcDeckRepository.disconnect()
        super.onCleared()
    }

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return ApexOptViewModel(container) as T
        }
    }
}
