package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.core.PowerProfile
import com.pcoptimizerpro.app.deck.LocalNetworkAccessState
import com.pcoptimizerpro.app.deck.LocalNetworkPermissionRules
import com.pcoptimizerpro.app.deck.PcDeckState
import com.pcoptimizerpro.app.deck.PinnedPeerRecord
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.MetricRow
import com.pcoptimizerpro.app.ui.components.SectionHeader
import com.pcoptimizerpro.app.ui.components.StatusPill
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.theme.StatusRed

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PcDeckScreen(
    deckState: PcDeckState,
    onRequestLocalNetworkPermission: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onStartDiscovery: () -> Unit,
    onStopDiscovery: () -> Unit,
    onOpenPairingSheet: () -> Unit,
    onConnectPinned: (PinnedPeerRecord) -> Unit,
    onRemovePinned: (String) -> Unit,
    onDisconnect: () -> Unit,
    onSelectPowerProfile: (PowerProfile) -> Unit,
    onPreviewMaintenance: () -> Unit,
    onRunMaintenance: () -> Unit,
    onFetchProcesses: () -> Unit,
    onLockPc: () -> Unit,
    onSleepPc: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionHeader(
                title = "PC Command Deck",
                subtitle = "Zero-cloud mTLS 1.3 LAN companion",
                trailing = {
                    StatusPill(
                        text = if (deckState.connectedPeer != null) "mTLS 1.3" else "Offline",
                        color = if (deckState.connectedPeer != null) StatusGreen else AccentBlue,
                    )
                },
            )
        }

        if (!deckState.isNativeCoreLoaded) {
            item {
                ApexCard {
                    Text("Native opt-core Not Bundled", style = MaterialTheme.typography.titleSmall, color = StatusAmber)
                    Text(
                        text = "Core mode: ${deckState.coreVersion}. Pairing validation, SAS math, and discovery work locally; live mTLS 1.3 PC sessions fail closed until libopt_core.so is built with scripts/build_android_uniffi.ps1.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        val perm = deckState.permissionState
        if (perm == LocalNetworkAccessState.DENIED_RATIONALE_NEEDED || perm == LocalNetworkAccessState.DENIED_FALLBACK) {
            item {
                ApexCard {
                    Text("Android 17 Local Network Permission", style = MaterialTheme.typography.titleMedium, color = StatusAmber)
                    Text(
                        text = if (perm == LocalNetworkAccessState.DENIED_RATIONALE_NEEDED) {
                            LocalNetworkPermissionRules.RATIONALE_COPY
                        } else {
                            LocalNetworkPermissionRules.DENIED_GUIDANCE
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onRequestLocalNetworkPermission, modifier = Modifier.weight(1f)) {
                            Text("Grant Access")
                        }
                        OutlinedButton(onClick = onOpenAppSettings, modifier = Modifier.weight(1f)) {
                            Text("App Settings")
                        }
                    }
                }
            }
        }

        if (!deckState.lastErrorMessage.isNullOrBlank()) {
            item {
                ApexCard {
                    Text(deckState.lastErrorMessage, style = MaterialTheme.typography.bodySmall, color = StatusRed)
                }
            }
        }

        if (!deckState.lastActionMessage.isNullOrBlank()) {
            item {
                ApexCard {
                    Text(deckState.lastActionMessage, style = MaterialTheme.typography.bodySmall, color = StatusGreen)
                }
            }
        }

        val connected = deckState.connectedPeer
        if (connected != null) {
            item {
                ApexCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(connected.deviceName, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text(
                                text = "${connected.osVersion} • Service ${connected.serviceVersion}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "Pin ${connected.spkiSha256Hex.take(12).uppercase()}",
                                style = MaterialTheme.typography.labelSmall,
                                color = StatusGreen,
                            )
                        }
                        OutlinedButton(onClick = onDisconnect) {
                            Text("Disconnect")
                        }
                    }
                }
            }

            val tele = deckState.liveTelemetry
            item {
                ApexCard {
                    Text("Live Telemetry HUD (1 Hz)", style = MaterialTheme.typography.titleMedium)
                    if (tele != null) {
                        MetricRow("CPU Usage", "${tele.cpuUsagePct.toInt()}%")
                        MetricRow("RAM Used", "${formatBytes(tele.ramUsedBytes)} / ${formatBytes(tele.ramTotalBytes)}")
                        tele.gpuTempC?.let { MetricRow("GPU Temp", "${it.toInt()} °C") }
                        tele.storageTempC?.let { MetricRow("NVMe/SATA Temp", "${it.toInt()} °C") }
                        MetricRow("Power Source", if (tele.onBatteryPower) "Battery (DC)" else "AC Power")
                    } else {
                        Text(
                            text = "Waiting for first encrypted telemetry frame…",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            item {
                ApexCard {
                    Text("Power Profile", style = MaterialTheme.typography.titleMedium)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PowerProfile.entries.forEach { profile ->
                            FilterChip(
                                selected = tele?.activePowerProfile == profile.rpcValue,
                                onClick = { onSelectPowerProfile(profile) },
                                label = { Text(profile.label) },
                            )
                        }
                    }
                }
            }

            item {
                ApexCard {
                    Text("Remote Controls", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onPreviewMaintenance, modifier = Modifier.weight(1f)) {
                            Text("Preview Cleanup")
                        }
                        Button(
                            onClick = onRunMaintenance,
                            enabled = deckState.maintenancePreview.isNotEmpty(),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Run Maintenance")
                        }
                    }
                    if (deckState.maintenancePreview.isNotEmpty()) {
                        deckState.maintenancePreview.forEach { item ->
                            MetricRow(item.label, formatBytes(item.estimatedBytes))
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onFetchProcesses, modifier = Modifier.weight(1f)) {
                            Text("Processes")
                        }
                        OutlinedButton(onClick = onLockPc, modifier = Modifier.weight(1f)) {
                            Text("Lock PC")
                        }
                        OutlinedButton(onClick = onSleepPc, modifier = Modifier.weight(1f)) {
                            Text("Sleep")
                        }
                    }
                }
            }

            if (deckState.processes.isNotEmpty()) {
                item {
                    ApexCard {
                        Text("Top PC Processes", style = MaterialTheme.typography.titleSmall)
                        deckState.processes.forEach { proc ->
                            MetricRow(
                                label = "${proc.name} (#${proc.pid})",
                                value = "${proc.cpuPct.toInt()}% • ${formatBytes(proc.privateBytes)}",
                            )
                        }
                    }
                }
            }
        } else {
            item {
                ApexCard {
                    Text("Pair & Discover", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Pre-authentication discovery never displays peer hostnames (CWE-348 protection). Verified names appear strictly after mTLS 1.3 handshake + 6-digit SAS match.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onOpenPairingSheet, modifier = Modifier.weight(1f)) {
                            Text("Pair PC")
                        }
                        OutlinedButton(
                            onClick = { if (deckState.isScanning) onStopDiscovery() else onStartDiscovery() },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (deckState.isScanning) "Stop Scan" else "Scan LAN")
                        }
                    }
                }
            }

            if (deckState.discoveredBeacons.isNotEmpty()) {
                item { Text("Discovered Opaque Beacons", style = MaterialTheme.typography.titleMedium) }
                items(deckState.discoveredBeacons, key = { it.endpointKey }) { beacon ->
                    ApexCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column {
                                Text(beacon.endpointKey, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    text = "${beacon.discoveredVia.label} • Unverified FP ${beacon.fingerprintPrefix}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(onClick = onOpenPairingSheet) {
                                Text("Verify & Pair")
                            }
                        }
                    }
                }
            }

            if (deckState.pinnedPeers.isNotEmpty()) {
                item { Text("Paired PCs (TOFU Pinned)", style = MaterialTheme.typography.titleMedium) }
                items(deckState.pinnedPeers, key = { it.id }) { peer ->
                    ApexCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(peer.verifiedDeviceName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                Text(
                                    text = "${peer.host}:${peer.port} • ${peer.shortFingerprint}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Row {
                                TextButton(onClick = { onConnectPinned(peer) }) { Text("Connect") }
                                TextButton(onClick = { onRemovePinned(peer.id) }) { Text("Forget", color = StatusRed) }
                            }
                        }
                    }
                }
            }
        }
    }
}
