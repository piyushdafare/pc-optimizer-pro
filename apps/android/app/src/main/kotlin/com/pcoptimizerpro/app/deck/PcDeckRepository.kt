package com.pcoptimizerpro.app.deck

import com.pcoptimizerpro.app.core.AuthenticatedPeerInfo
import com.pcoptimizerpro.app.core.CoreIdentity
import com.pcoptimizerpro.app.core.LanDeckClient
import com.pcoptimizerpro.app.core.MaintenancePreviewItem
import com.pcoptimizerpro.app.core.MaintenanceRunResult
import com.pcoptimizerpro.app.core.OptCoreBridge
import com.pcoptimizerpro.app.core.PcProcessEntry
import com.pcoptimizerpro.app.core.PcTelemetrySnapshot
import com.pcoptimizerpro.app.core.PowerProfile
import com.pcoptimizerpro.app.core.ValidatedEndpoint
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class PendingSasVerification(
    val endpoint: ValidatedEndpoint,
    val remoteSpkiSha256Hex: String,
    val sasCode6Digit: String,
    val userConfirmed: Boolean = false,
)

data class PcDeckState(
    val isNativeCoreLoaded: Boolean = OptCoreBridge.isNativeLoaded,
    val coreVersion: String = OptCoreBridge.coreVersion(),
    val localIdentity: CoreIdentity? = null,
    val pinnedPeers: List<PinnedPeerRecord> = emptyList(),
    val discoveredBeacons: List<DiscoveryBeacon> = emptyList(),
    val isScanning: Boolean = false,
    val permissionState: LocalNetworkAccessState = LocalNetworkAccessState.NOT_REQUIRED,
    val pendingSas: PendingSasVerification? = null,
    val connectedPeer: AuthenticatedPeerInfo? = null,
    val liveTelemetry: PcTelemetrySnapshot? = null,
    val processes: List<PcProcessEntry> = emptyList(),
    val maintenancePreview: List<MaintenancePreviewItem> = emptyList(),
    val lastActionMessage: String? = null,
    val lastErrorMessage: String? = null,
)

/**
 * Coordinates Local Network permission gating, opaque mDNS/UDP discovery,
 * TOFU SPKI pinning + 6-digit SAS verification, and 1 Hz mTLS 1.3 PC Command Deck telemetry.
 */
class PcDeckRepository(
    val permissionGate: LocalNetworkPermissionGate,
    val discoveryManager: LanDiscoveryManager,
    private val pairingStore: PairingStore,
    private val clientFactory: () -> LanDeckClient = { OptCoreBridge.createLanDeckClient() },
    private val scope: CoroutineScope,
) {

    private val _state = MutableStateFlow(
        PcDeckState(
            localIdentity = pairingStore.getOrCreateIdentity(),
            pinnedPeers = pairingStore.loadPinnedPeers(),
            permissionState = permissionGate.currentState(),
        ),
    )
    val state: StateFlow<PcDeckState> = _state.asStateFlow()

    private var activeClient: LanDeckClient? = null
    private var telemetryJob: Job? = null

    init {
        scope.launch {
            discoveryManager.beacons.collect { list ->
                _state.value = _state.value.copy(discoveredBeacons = list)
            }
        }
        scope.launch {
            discoveryManager.isScanning.collect { scanning ->
                _state.value = _state.value.copy(isScanning = scanning)
            }
        }
    }

    fun refreshPermissionState(shouldShowRationale: Boolean = false) {
        _state.value = _state.value.copy(
            permissionState = permissionGate.currentState(shouldShowRationale),
        )
    }

    fun startDiscovery() {
        refreshPermissionState()
        val perm = _state.value.permissionState
        if (perm != LocalNetworkAccessState.GRANTED && perm != LocalNetworkAccessState.NOT_REQUIRED) {
            _state.value = _state.value.copy(lastErrorMessage = LocalNetworkPermissionRules.DENIED_GUIDANCE)
            return
        }
        _state.value = _state.value.copy(lastErrorMessage = null, lastActionMessage = "Scanning local network (opaque beacons only)…")
        discoveryManager.startMdnsDiscovery()
        scope.launch(Dispatchers.IO) {
            discoveryManager.runUdpFallbackScan()
        }
    }

    fun stopDiscovery() {
        discoveryManager.stopMdnsDiscovery()
    }

    fun preparePairingFromUri(rawUri: String): Result<PendingSasVerification> {
        val parsed = OptCoreBridge.parsePairingUri(rawUri).getOrElse { err ->
            _state.value = _state.value.copy(lastErrorMessage = err.message)
            return Result.failure(err)
        }
        val identity = _state.value.localIdentity ?: pairingStore.getOrCreateIdentity()
        val sas = OptCoreBridge.computeSas6Digit(identity.spkiSha256Hex, parsed.spkiSha256Hex)
        val pending = PendingSasVerification(
            endpoint = ValidatedEndpoint(parsed.host, parsed.port),
            remoteSpkiSha256Hex = parsed.spkiSha256Hex,
            sasCode6Digit = sas,
            userConfirmed = false,
        )
        _state.value = _state.value.copy(pendingSas = pending, lastErrorMessage = null)
        return Result.success(pending)
    }

    fun preparePairingFromManual(rawEndpoint: String, remotePinHex: String): Result<PendingSasVerification> {
        val endpoint = OptCoreBridge.validateManualHost(rawEndpoint).getOrElse { err ->
            _state.value = _state.value.copy(lastErrorMessage = err.message)
            return Result.failure(err)
        }
        val normalizedPin = OptCoreBridge.normalizeHexPin(remotePinHex).getOrElse { err ->
            _state.value = _state.value.copy(lastErrorMessage = err.message)
            return Result.failure(err)
        }
        val identity = _state.value.localIdentity ?: pairingStore.getOrCreateIdentity()
        val sas = OptCoreBridge.computeSas6Digit(identity.spkiSha256Hex, normalizedPin)
        val pending = PendingSasVerification(
            endpoint = endpoint,
            remoteSpkiSha256Hex = normalizedPin,
            sasCode6Digit = sas,
            userConfirmed = false,
        )
        _state.value = _state.value.copy(pendingSas = pending, lastErrorMessage = null)
        return Result.success(pending)
    }

    fun confirmPendingSasAndConnect() {
        val pending = _state.value.pendingSas ?: return
        val confirmed = pending.copy(userConfirmed = true)
        _state.value = _state.value.copy(pendingSas = confirmed, lastErrorMessage = null)
        scope.launch(Dispatchers.IO) {
            connectWithMtls(confirmed.endpoint, confirmed.remoteSpkiSha256Hex)
        }
    }

    fun clearPendingSas() {
        _state.value = _state.value.copy(pendingSas = null)
    }

    fun connectToPinnedPeer(peer: PinnedPeerRecord) {
        scope.launch(Dispatchers.IO) {
            connectWithMtls(ValidatedEndpoint(peer.host, peer.port), peer.spkiSha256Hex)
        }
    }

    fun removePinnedPeer(peerId: String) {
        pairingStore.removePinnedPeer(peerId)
        _state.value = _state.value.copy(
            pinnedPeers = pairingStore.loadPinnedPeers(),
            lastActionMessage = "Removed pinned peer fingerprint.",
        )
    }

    private suspend fun connectWithMtls(endpoint: ValidatedEndpoint, pinnedSpkiHex: String) {
        disconnect()
        val client = clientFactory()
        val result = client.connect(endpoint, pinnedSpkiHex)
        result.onSuccess { authInfo ->
            activeClient = client
            pairingStore.savePinnedPeer(
                PinnedPeerRecord(
                    id = UUID.randomUUID().toString(),
                    host = endpoint.host,
                    port = endpoint.port,
                    spkiSha256Hex = authInfo.spkiSha256Hex,
                    verifiedDeviceName = authInfo.deviceName,
                    verifiedOsVersion = authInfo.osVersion,
                    pairedAtEpochMs = System.currentTimeMillis(),
                ),
            )
            _state.value = _state.value.copy(
                pendingSas = null,
                connectedPeer = authInfo,
                pinnedPeers = pairingStore.loadPinnedPeers(),
                lastActionMessage = "Authenticated mTLS 1.3 session established with ${authInfo.deviceName}.",
                lastErrorMessage = null,
            )
            startTelemetryLoop(client)
        }.onFailure { err ->
            client.close()
            _state.value = _state.value.copy(
                lastErrorMessage = err.message ?: "Unable to establish mTLS 1.3 session.",
            )
        }
    }

    private fun startTelemetryLoop(client: LanDeckClient) {
        telemetryJob?.cancel()
        telemetryJob = scope.launch(Dispatchers.IO) {
            while (isActive && client.isConnected) {
                client.fetchTelemetry()
                    .onSuccess { snap ->
                        _state.value = _state.value.copy(liveTelemetry = snap)
                    }
                delay(1_000L)
            }
        }
    }

    fun setPowerProfile(profile: PowerProfile) {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.setPowerProfile(profile)
                .onSuccess { msg -> _state.value = _state.value.copy(lastActionMessage = msg, lastErrorMessage = null) }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun previewMaintenance() {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.previewMaintenance()
                .onSuccess { items ->
                    _state.value = _state.value.copy(
                        maintenancePreview = items,
                        lastActionMessage = "Dry-run preview loaded (${items.size} item(s)).",
                        lastErrorMessage = null,
                    )
                }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun runMaintenance(selectedIds: List<String>) {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.runMaintenance(selectedIds)
                .onSuccess { res: MaintenanceRunResult ->
                    _state.value = _state.value.copy(
                        lastActionMessage = res.summary,
                        lastErrorMessage = null,
                    )
                }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun fetchProcesses() {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.fetchProcesses(limit = 20)
                .onSuccess { list ->
                    _state.value = _state.value.copy(
                        processes = list,
                        lastErrorMessage = null,
                    )
                }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun lockPc() {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.lockPc()
                .onSuccess { _state.value = _state.value.copy(lastActionMessage = "PC lock command sent.", lastErrorMessage = null) }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun sleepPc() {
        val client = activeClient ?: return failNotConnected()
        scope.launch(Dispatchers.IO) {
            client.sleepPc()
                .onSuccess { _state.value = _state.value.copy(lastActionMessage = "PC sleep command sent.", lastErrorMessage = null) }
                .onFailure { err -> _state.value = _state.value.copy(lastErrorMessage = err.message) }
        }
    }

    fun disconnect() {
        telemetryJob?.cancel()
        telemetryJob = null
        activeClient?.close()
        activeClient = null
        _state.value = _state.value.copy(
            connectedPeer = null,
            liveTelemetry = null,
            processes = emptyList(),
            maintenancePreview = emptyList(),
        )
    }

    fun clearMessages() {
        _state.value = _state.value.copy(lastActionMessage = null, lastErrorMessage = null)
    }

    private fun failNotConnected() {
        _state.value = _state.value.copy(lastErrorMessage = "Connect to a paired PC over mTLS 1.3 first.")
    }
}
