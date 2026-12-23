package com.pcoptimizerpro.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.pcoptimizerpro.app.ui.components.ApexCard
import com.pcoptimizerpro.app.ui.components.MetricRow
import com.pcoptimizerpro.app.ui.components.SectionHeader
import com.pcoptimizerpro.app.ui.components.SparklineChart
import com.pcoptimizerpro.app.ui.components.StatusPill
import com.pcoptimizerpro.app.ui.components.formatBytes
import com.pcoptimizerpro.app.ui.components.thermalStatusColor
import com.pcoptimizerpro.app.ui.theme.AccentBlue
import com.pcoptimizerpro.app.ui.theme.StatusAmber
import com.pcoptimizerpro.app.ui.theme.StatusGreen
import com.pcoptimizerpro.app.ui.theme.StatusRed
import com.pcoptimizerpro.app.ui.viewmodel.MainUiState
import java.util.Locale

@Composable
fun BatteryThermalScreen(
    uiState: MainUiState,
    modifier: Modifier = Modifier,
) {
    val tele = uiState.telemetry
    val battery = tele?.battery
    val memory = tele?.memory

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionHeader(
                title = "Battery & Thermals",
                subtitle = "Real BatteryManager, PowerManager & read-only MemoryInfo",
            )
        }

        item {
            ApexCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Battery Telemetry", style = MaterialTheme.typography.titleMedium)
                    StatusPill(
                        text = battery?.let { "${it.levelPct}% • ${if (it.isCharging) "Charging" else "On Battery"}" } ?: "—",
                        color = when {
                            battery == null -> AccentBlue
                            battery.levelPct <= 20 -> StatusRed
                            battery.isCharging -> StatusGreen
                            else -> AccentBlue
                        },
                    )
                }
                if (battery != null) {
                    LinearProgressIndicator(
                        progress = { (battery.levelPct / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    MetricRow("Power Source", battery.chargeSourceLabel)
                    MetricRow("Health", battery.healthLabel, accent = if (battery.healthLabel == "Good") StatusGreen else StatusAmber)
                    MetricRow(
                        "Temperature",
                        String.format(Locale.US, "%.1f °C", battery.temperatureC),
                        accent = if (battery.temperatureC >= 40f) StatusRed else MaterialTheme.colorScheme.onSurface,
                    )
                    MetricRow("Voltage", "${battery.voltageMv} mV")
                    battery.chargeCounterUah?.let { uah ->
                        MetricRow("Charge Counter", String.format(Locale.US, "%.0f mAh", uah / 1000.0))
                    }
                    battery.currentNowUa?.let { ua ->
                        MetricRow("Current Draw", String.format(Locale.US, "%.0f mA", ua / 1000.0))
                    }
                }
            }
        }

        item {
            ApexCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Thermal Headroom (10s)", style = MaterialTheme.typography.titleMedium)
                    StatusPill(
                        text = tele?.thermalStatusLabel ?: "Unknown",
                        color = thermalStatusColor(tele?.thermalStatus ?: 0),
                    )
                }
                MetricRow(
                    "Forecast Headroom",
                    tele?.thermalHeadroom10s?.let { String.format(Locale.US, "%.2f (≥1.0 = throttling)", it) }
                        ?: "Not exposed by OEM HAL",
                )
                val headroomSeries = tele?.history?.mapNotNull { it.thermalHeadroom }.orEmpty()
                Text(
                    text = if (headroomSeries.isNotEmpty()) "Thermal headroom trend" else "Battery temperature trend (°C)",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SparklineChart(
                    values = if (headroomSeries.isNotEmpty()) {
                        headroomSeries
                    } else {
                        tele?.history?.map { it.batteryTempC }.orEmpty()
                    },
                    lineColor = thermalStatusColor(tele?.thermalStatus ?: 0),
                )
            }
        }

        item {
            ApexCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Memory Diagnostics (Read-Only)", style = MaterialTheme.typography.titleMedium)
                    StatusPill(
                        text = if (memory?.isLowMemory == true) "Low Memory" else "Healthy",
                        color = if (memory?.isLowMemory == true) StatusRed else StatusGreen,
                    )
                }
                if (memory != null) {
                    LinearProgressIndicator(
                        progress = { (memory.usedPercent / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    MetricRow("Used", "${formatBytes(memory.usedBytes)} (${memory.usedPercent.toInt()}%)")
                    MetricRow("Available", formatBytes(memory.availableBytes), accent = StatusGreen)
                    MetricRow("Low-Memory Threshold", formatBytes(memory.thresholdBytes))
                    MetricRow("Total RAM", formatBytes(memory.totalBytes))
                }
                Text(
                    text = "Android's kernel manages background memory automatically. ClearCore never forcibly terminates other apps or advertises fake RAM boosts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
