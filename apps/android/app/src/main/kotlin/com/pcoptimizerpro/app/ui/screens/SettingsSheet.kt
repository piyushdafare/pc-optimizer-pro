package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.adapter.PorterCacheAdapter
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.MetricRow
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.components.formatTimestamp
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.ThemeMode
import com.pcoptimizerpro.app.ui.viewmodel.MainUiState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSheet(
    uiState: MainUiState,
    onDismiss: () -> Unit,
    onSelectTheme: (ThemeMode) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onRequestPorterToggle: (Boolean) -> Unit,
    onRunOptionalCacheTrim: () -> Unit,
) {
    val prefs = uiState.preferences
    val adapter = uiState.adapterStatus

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Settings", style = MaterialTheme.typography.headlineSmall)

            ApexCard {
                Text("Appearance", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = prefs.themeMode == mode,
                            onClick = { onSelectTheme(mode) },
                            label = { Text(mode.name.lowercase().replaceFirstChar { it.uppercase() }) },
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Material You Dynamic Color", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Use wallpaper palette on Android 14+ instead of MSIX obsidian tokens.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = prefs.dynamicColorEnabled,
                        onCheckedChange = onToggleDynamicColor,
                    )
                }
            }

            ApexCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Optional Shizuku / Porter Adapter", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Off by default. Exposes only fixed 'pm trim-caches <bytes>'.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = prefs.powerUserAdapterEnabled,
                        onCheckedChange = onRequestPorterToggle,
                    )
                }
                if (adapter != null) {
                    MetricRow("Installed", if (adapter.isInstalled) "Detected" else "Not Installed")
                    MetricRow("Binder Ready", if (adapter.isBinderReady) "Yes" else "No")
                }
                if (prefs.powerUserAdapterEnabled) {
                    OutlinedButton(
                        onClick = onRunOptionalCacheTrim,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Request Fixed Cache Trim (2 GB Target)")
                    }
                }
            }

            ApexCard {
                Text("Cleanup History", style = MaterialTheme.typography.titleMedium)
                if (uiState.cleanupHistory.isEmpty()) {
                    Text(
                        text = "No user-approved deletions recorded yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    uiState.cleanupHistory.take(10).forEach { entry ->
                        MetricRow(
                            label = "${entry.sourceLabel} • ${formatTimestamp(entry.timestampEpochMs)}",
                            value = "${entry.filesDeleted} (${formatBytes(entry.bytesReclaimed)})",
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
fun PorterDisclosureDialog(
    onAccept: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text("Enable Optional Power-User Adapter?", color = StatusAmber)
        },
        text = {
            Text(PorterCacheAdapter.DISCLOSURE_TEXT)
        },
        confirmButton = {
            Button(onClick = onAccept) {
                Text("I Understand — Enable")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Keep Disabled")
            }
        },
    )
}
