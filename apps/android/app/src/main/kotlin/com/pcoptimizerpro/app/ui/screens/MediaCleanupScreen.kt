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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.storage.MediaSource
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.SectionHeader
import com.pcoptimizerpro.app.ui.components.StatusPill
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.theme.StatusRed
import com.pcoptimizerpro.app.ui.viewmodel.MainUiState

@Composable
fun MediaCleanupScreen(
    uiState: MainUiState,
    onScanMediaStore: () -> Unit,
    onLaunchPhotoPicker: () -> Unit,
    onLaunchSafTree: () -> Unit,
    onToggleFile: (String) -> Unit,
    onDeleteSelected: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val summary = uiState.mediaSummary
    val selectedCount = uiState.selectedForDeletion.size
    val selectedBytes = summary?.let { s ->
        val map = LinkedHashMap<String, Long>()
        s.duplicateGroups.forEach { g -> g.files.forEach { map[it.id] = it.sizeBytes } }
        s.largeFiles.forEach { map[it.id] = it.sizeBytes }
        uiState.selectedForDeletion.sumOf { map[it] ?: 0L }
    } ?: 0L

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionHeader(
                title = "Media Cleanup",
                subtitle = "MediaStore, Photo Picker & SAF (no broad storage access)",
            )
        }

        item {
            ApexCard {
                Text("Choose Scan Source", style = MaterialTheme.typography.titleMedium)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onScanMediaStore,
                        enabled = !uiState.isScanningMedia,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("MediaStore")
                    }
                    OutlinedButton(
                        onClick = onLaunchPhotoPicker,
                        enabled = !uiState.isScanningMedia,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Photo Picker")
                    }
                }
                OutlinedButton(
                    onClick = onLaunchSafTree,
                    enabled = !uiState.isScanningMedia,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Scan Folder via Storage Access Framework")
                }
                Text(
                    text = "Exact duplicate detection uses size bucketing followed by streaming SHA-256 content hashing. Nothing is ever deleted without your confirmation.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (uiState.isScanningMedia) {
            item { LinearProgressIndicator(modifier = Modifier.fillMaxWidth()) }
        }

        if (summary != null) {
            item {
                ApexCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("Preview Summary", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = "${summary.scannedCount} scanned • ${summary.duplicateGroups.size} duplicate group(s)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        StatusPill(
                            text = formatBytes(summary.totalReclaimableBytes),
                            color = if (summary.totalReclaimableBytes > 0L) StatusGreen else AccentBlue,
                        )
                    }
                    if (selectedCount > 0) {
                        Button(
                            onClick = onDeleteSelected,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Review & Delete $selectedCount Selected (${formatBytes(selectedBytes)})")
                        }
                    }
                }
            }

            if (summary.duplicateGroups.isEmpty() && summary.largeFiles.isEmpty()) {
                item {
                    ApexCard {
                        Text("No Duplicates or Large Files Found", style = MaterialTheme.typography.titleSmall, color = StatusGreen)
                        Text(
                            text = "Every file scanned across this selection is unique and under the 25 MB large-file threshold.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            if (summary.duplicateGroups.isNotEmpty()) {
                item {
                    Text(
                        text = "Exact SHA-256 Duplicates",
                        style = MaterialTheme.typography.titleMedium,
                        color = StatusAmber,
                    )
                }
                items(summary.duplicateGroups, key = { it.sha256Hex }) { group ->
                    ApexCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "SHA-256 ${group.sha256Hex.take(12).uppercase()}…",
                                style = MaterialTheme.typography.labelSmall,
                                color = AccentBlue,
                            )
                            Text(
                                text = "Reclaim ${formatBytes(group.reclaimableBytes)}",
                                style = MaterialTheme.typography.labelMedium,
                                color = StatusGreen,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        group.files.forEachIndexed { idx, file ->
                            val isReadOnlyPicker = file.source == MediaSource.PHOTO_PICKER
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = file.id in uiState.selectedForDeletion,
                                    onCheckedChange = { onToggleFile(file.id) },
                                    enabled = !isReadOnlyPicker,
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = file.displayName,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = if (idx == 0) FontWeight.SemiBold else FontWeight.Normal,
                                    )
                                    Text(
                                        text = "${formatBytes(file.sizeBytes)} • ${if (idx == 0) "Oldest (keep)" else "Duplicate copy"}${if (isReadOnlyPicker) " • Picker preview only" else ""}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (summary.largeFiles.isNotEmpty()) {
                item {
                    Text(
                        text = "Large Files (≥25 MB)",
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
                items(summary.largeFiles, key = { "large_${it.id}" }) { file ->
                    ApexCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = file.id in uiState.selectedForDeletion,
                                onCheckedChange = { onToggleFile(file.id) },
                                enabled = file.source != MediaSource.PHOTO_PICKER,
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(file.displayName, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    text = "${file.mimeType} • ${file.source.name}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Text(
                                text = formatBytes(file.sizeBytes),
                                style = MaterialTheme.typography.titleSmall,
                                color = StatusRed,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }
    }
}
