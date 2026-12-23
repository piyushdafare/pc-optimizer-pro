package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.DesktopWindows
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Thermostat
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.deck.PcDeckState
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.HealthGaugeRing
import com.pcoptimizerpro.app.ui.components.MetricRow
import com.pcoptimizerpro.app.ui.components.SectionHeader
import com.pcoptimizerpro.app.ui.components.StatusPill
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.components.thermalStatusColor
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.viewmodel.MainUiState

@Composable
fun OverviewScreen(
    uiState: MainUiState,
    deckState: PcDeckState,
    onNavigateTab: (Int) -> Unit,
    onRefreshAudit: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tele = uiState.telemetry
    val vol = uiState.storageReport?.volume

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            SectionHeader(
                title = "Device Health",
                subtitle = "100% standalone native Android diagnostics",
                trailing = {
                    StatusPill(
                        text = if (deckState.connectedPeer != null) "PC Linked" else "Standalone",
                        color = if (deckState.connectedPeer != null) StatusGreen else AccentBlue,
                    )
                },
            )
        }

        item {
            ApexCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    HealthGaugeRing(
                        score = uiState.healthScore.score,
                        grade = uiState.healthScore.grade,
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = when {
                                uiState.healthScore.score >= 85 -> "Great Condition"
                                uiState.healthScore.score >= 70 -> "Good Condition"
                                uiState.healthScore.score >= 50 -> "Needs Attention"
                                else -> "Action Recommended"
                            },
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        if (uiState.healthScore.deductions.isNotEmpty()) {
                            uiState.healthScore.deductions.take(2).forEach { item ->
                                Text(
                                    text = "• $item",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = StatusAmber,
                                )
                            }
                        } else {
                            Text(
                                text = "No immediate maintenance bottlenecks detected.",
                                style = MaterialTheme.typography.bodySmall,
                                color = StatusGreen,
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        OutlinedButton(onClick = onRefreshAudit) {
                            Text("Re-run Audit")
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ApexCard(modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = Icons.Rounded.Storage,
                        contentDescription = null,
                        tint = AccentBlue,
                        modifier = Modifier.size(20.dp),
                    )
                    Text("Storage Free", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        text = if (vol != null && vol.totalBytes > 0L) formatBytes(vol.freeBytes) else "—",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = if (vol != null && vol.totalBytes > 0L) "${vol.freePercent.toInt()}% available" else "Tap Storage",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                ApexCard(modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = Icons.Rounded.BatteryChargingFull,
                        contentDescription = null,
                        tint = StatusGreen,
                        modifier = Modifier.size(20.dp),
                    )
                    Text("Battery", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        text = tele?.let { "${it.battery.levelPct}%" } ?: "—",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = tele?.let { "${it.battery.temperatureC}°C • ${it.battery.healthLabel}" } ?: "Reading…",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ApexCard(modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = Icons.Rounded.Thermostat,
                        contentDescription = null,
                        tint = thermalStatusColor(tele?.thermalStatus ?: 0),
                        modifier = Modifier.size(20.dp),
                    )
                    Text("Thermals", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        text = tele?.thermalStatusLabel ?: "—",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = tele?.thermalHeadroom10s?.let {
                            String.format("Headroom %.2f", it)
                        } ?: "10s headroom N/A",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                ApexCard(modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = Icons.Rounded.Memory,
                        contentDescription = null,
                        tint = AccentBlue,
                        modifier = Modifier.size(20.dp),
                    )
                    Text("RAM (Read-Only)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        text = tele?.let { formatBytes(it.memory.availableBytes) } ?: "—",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = tele?.let { "free of ${formatBytes(it.memory.totalBytes)}" } ?: "Reading…",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            ApexCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Rounded.CleaningServices, contentDescription = null, tint = AccentBlue)
                    Text("Storage & Cleanup", style = MaterialTheme.typography.titleMedium)
                }
                MetricRow(
                    label = "Dormant apps (≥${uiState.dormantThresholdDays}d)",
                    value = if (vol?.hasUsageAccess == true) "${uiState.dormantApps.size} apps" else "Grant Usage Access",
                )
                MetricRow(
                    label = "Duplicate media found",
                    value = uiState.mediaSummary?.let {
                        "${it.duplicateGroups.size} groups (${formatBytes(it.totalReclaimableBytes)})"
                    } ?: "Not scanned yet",
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = { onNavigateTab(1) },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Audit Apps")
                    }
                    OutlinedButton(
                        onClick = { onNavigateTab(2) },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Find Duplicates")
                    }
                }
            }
        }

        item {
            ApexCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Rounded.DesktopWindows, contentDescription = null, tint = AccentBlue)
                    Text("Optional PC Command Deck", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    text = deckState.connectedPeer?.let {
                        "Connected over mTLS 1.3 to ${it.deviceName} (${it.osVersion})."
                    } ?: "Pair with your Windows PC over your local network using zero-cloud mTLS 1.3 & 6-digit SAS verification.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = { onNavigateTab(4) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (deckState.connectedPeer != null) "Open Live HUD" else "Open PC Deck")
                }
            }
        }

        item {
            ApexCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Rounded.Security, contentDescription = null, tint = StatusGreen)
                    Text("Privacy & Honest Utility Guarantees", style = MaterialTheme.typography.titleSmall)
                }
                Text(
                    text = "No cloud telemetry, no broad all-files storage access, and no fake background-process RAM boosters. Cleartext LAN traffic is blocked at the manifest and network-config level.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
