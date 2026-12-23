package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.storage.AuditedAppEntry
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.MetricRow
import com.pcoptimizerpro.app.ui.components.SectionHeader
import com.pcoptimizerpro.app.ui.components.StatusPill
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.viewmodel.MainUiState

@Composable
fun StorageAuditorScreen(
    uiState: MainUiState,
    onRefresh: () -> Unit,
    onSelectThreshold: (Int) -> Unit,
    onOpenUsageAccessSettings: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val report = uiState.storageReport
    val volume = report?.volume

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionHeader(
                title = "Storage & App Auditor",
                subtitle = "Powered by StorageStatsManager & UsageStatsManager",
                trailing = {
                    OutlinedButton(onClick = onRefresh, enabled = !uiState.isScanningStorage) {
                        Text(if (uiState.isScanningStorage) "Scanning…" else "Refresh")
                    }
                },
            )
        }

        if (uiState.isScanningStorage) {
            item {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
        }

        if (volume != null) {
            item {
                ApexCard {
                    val usedRatio = if (volume.totalBytes > 0L) {
                        (volume.usedBytes.toFloat() / volume.totalBytes.toFloat()).coerceIn(0f, 1f)
                    } else {
                        0f
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Internal Volume", style = MaterialTheme.typography.titleMedium)
                        StatusPill(
                            text = "${volume.freePercent.toInt()}% Free",
                            color = if (volume.freePercent >= 15f) StatusGreen else StatusAmber,
                        )
                    }
                    LinearProgressIndicator(
                        progress = { usedRatio },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    MetricRow("Used", formatBytes(volume.usedBytes))
                    MetricRow("Available", formatBytes(volume.freeBytes), accent = StatusGreen)
                    MetricRow("Total Capacity", formatBytes(volume.totalBytes))
                    if (volume.hasUsageAccess) {
                        MetricRow("Reported App Cache", formatBytes(volume.totalCacheBytes), accent = AccentBlue)
                    }
                }
            }
        }

        if (volume?.hasUsageAccess != true) {
            item {
                ApexCard {
                    Text("Usage Access Needed for Per-App Breakdown", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Android requires explicit Usage Access permission before apps can query StorageStatsManager cache/data totals or detect dormant apps. Your data never leaves this device.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(
                        onClick = onOpenUsageAccessSettings,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open Usage Access Settings")
                    }
                }
            }
        } else {
            item {
                ApexCard {
                    Text("Dormant App Filter", style = MaterialTheme.typography.titleSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(30, 60, 90).forEach { days ->
                            FilterChip(
                                selected = uiState.dormantThresholdDays == days,
                                onClick = { onSelectThreshold(days) },
                                label = { Text("≥${days}d idle") },
                            )
                        }
                    }
                    Text(
                        text = "${uiState.dormantApps.size} non-system app(s) inactive for ${uiState.dormantThresholdDays}+ days.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (uiState.dormantApps.isNotEmpty()) {
                item {
                    Text(
                        text = "Dormant Candidates",
                        style = MaterialTheme.typography.titleMedium,
                        color = StatusAmber,
                    )
                }
                items(uiState.dormantApps, key = { "dormant_${it.packageName}" }) { app ->
                    AppStorageRow(app = app, highlightDormant = true, onOpenAppInfo = onOpenAppInfo)
                }
            }

            val topApps = report.apps.take(40)
            item {
                Text(
                    text = "Largest Apps (${topApps.size})",
                    style = MaterialTheme.typography.titleMedium,
                )
            }
            items(topApps, key = { it.packageName }) { app ->
                AppStorageRow(app = app, highlightDormant = false, onOpenAppInfo = onOpenAppInfo)
            }
        }
    }
}

@Composable
private fun AppStorageRow(
    app: AuditedAppEntry,
    highlightDormant: Boolean,
    onOpenAppInfo: (String) -> Unit,
) {
    ApexCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.label,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = formatBytes(app.totalBytes),
                style = MaterialTheme.typography.titleSmall,
                color = if (highlightDormant) StatusAmber else AccentBlue,
                fontWeight = FontWeight.Bold,
            )
        }
        MetricRow("App", formatBytes(app.appBytes))
        MetricRow("Data", formatBytes(app.dataBytes))
        MetricRow("Cache", formatBytes(app.cacheBytes))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = app.inactiveDays?.let { "Last opened ${it}d ago" } ?: "Usage time unavailable",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = { onOpenAppInfo(app.packageName) }) {
                Text("App Info")
            }
        }
    }
}
