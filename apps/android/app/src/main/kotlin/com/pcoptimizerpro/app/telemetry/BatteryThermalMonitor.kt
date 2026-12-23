package com.pcoptimizerpro.app.telemetry

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.PowerManager
import android.os.SystemClock

data class BatterySnapshot(
    val levelPct: Int,
    val isCharging: Boolean,
    val chargeSourceLabel: String,
    val voltageMv: Int,
    val temperatureC: Float,
    val healthLabel: String,
    val chargeCounterUah: Long?,
    val currentNowUa: Long?,
)

data class MemorySnapshot(
    val totalBytes: Long,
    val availableBytes: Long,
    val usedBytes: Long,
    val thresholdBytes: Long,
    val isLowMemory: Boolean,
) {
    val usedPercent: Float
        get() = if (totalBytes > 0L) (usedBytes.toFloat() / totalBytes.toFloat()) * 100f else 0f
}

data class ThermalSample(
    val timestampElapsedMs: Long,
    val thermalStatus: Int,
    val thermalHeadroom: Float?,
    val batteryTempC: Float,
)

data class DeviceTelemetrySnapshot(
    val battery: BatterySnapshot,
    val memory: MemorySnapshot,
    val thermalStatus: Int,
    val thermalStatusLabel: String,
    val thermalHeadroom10s: Float?,
    val history: List<ThermalSample>,
)

/**
 * Fixed-size ring buffer storing recent thermal headroom and battery temperature samples.
 */
class ThermalHistoryBuffer(private val capacity: Int = 30) {
    private val samples = ArrayDeque<ThermalSample>(capacity)

    @Synchronized
    fun record(sample: ThermalSample) {
        if (samples.size >= capacity) {
            samples.removeFirst()
        }
        samples.addLast(sample)
    }

    @Synchronized
    fun snapshot(): List<ThermalSample> = samples.toList()
}

/**
 * Honest, read-only device telemetry monitor using BatteryManager, PowerManager thermal
 * APIs, and ActivityManager.MemoryInfo. Never attempts background-process termination or RAM "boosts".
 */
class BatteryThermalMonitor(private val context: Context) {

    private val historyBuffer = ThermalHistoryBuffer(capacity = 30)

    fun capture(): DeviceTelemetrySnapshot {
        val battery = readBattery()
        val memory = readMemoryReadOnly()
        val powerManager = context.getSystemService(PowerManager::class.java)

        val thermalStatus = runCatching {
            powerManager?.currentThermalStatus ?: PowerManager.THERMAL_STATUS_NONE
        }.getOrDefault(PowerManager.THERMAL_STATUS_NONE)

        val headroom = runCatching {
            val raw = powerManager?.getThermalHeadroom(10)
            if (raw != null && raw.isFinite() && raw >= 0f) raw else null
        }.getOrNull()

        historyBuffer.record(
            ThermalSample(
                timestampElapsedMs = SystemClock.elapsedRealtime(),
                thermalStatus = thermalStatus,
                thermalHeadroom = headroom,
                batteryTempC = battery.temperatureC,
            ),
        )

        return DeviceTelemetrySnapshot(
            battery = battery,
            memory = memory,
            thermalStatus = thermalStatus,
            thermalStatusLabel = thermalLabel(thermalStatus),
            thermalHeadroom10s = headroom,
            history = historyBuffer.snapshot(),
        )
    }

    private fun readBattery(): BatterySnapshot {
        val sticky = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = sticky?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = sticky?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val levelPct = if (level >= 0 && scale > 0) ((level * 100f) / scale).toInt().coerceIn(0, 100) else 0

        val status = sticky?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL

        val plugged = sticky?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val chargeSource = when (plugged) {
            BatteryManager.BATTERY_PLUGGED_AC -> "AC Charger"
            BatteryManager.BATTERY_PLUGGED_USB -> "USB"
            BatteryManager.BATTERY_PLUGGED_WIRELESS -> "Wireless"
            BatteryManager.BATTERY_PLUGGED_DOCK -> "Dock"
            else -> "Discharging"
        }

        val voltageMv = sticky?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0) ?: 0
        val tempTenths = sticky?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        val tempC = tempTenths / 10f

        val healthInt = sticky?.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN)
            ?: BatteryManager.BATTERY_HEALTH_UNKNOWN
        val healthLabel = when (healthInt) {
            BatteryManager.BATTERY_HEALTH_GOOD -> "Good"
            BatteryManager.BATTERY_HEALTH_OVERHEAT -> "Overheat"
            BatteryManager.BATTERY_HEALTH_DEAD -> "Degraded / Replace"
            BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "Over Voltage"
            BatteryManager.BATTERY_HEALTH_COLD -> "Cold"
            else -> "Unknown"
        }

        val batteryManager = context.getSystemService(BatteryManager::class.java)
        val chargeCounter = batteryManager?.getLongProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)
            ?.takeIf { it > 0L && it != Long.MIN_VALUE }
        val currentNow = batteryManager?.getLongProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW)
            ?.takeIf { it != Long.MIN_VALUE && it != 0L }

        return BatterySnapshot(
            levelPct = levelPct,
            isCharging = isCharging,
            chargeSourceLabel = chargeSource,
            voltageMv = voltageMv,
            temperatureC = tempC,
            healthLabel = healthLabel,
            chargeCounterUah = chargeCounter,
            currentNowUa = currentNow,
        )
    }

    private fun readMemoryReadOnly(): MemorySnapshot {
        val am = context.getSystemService(ActivityManager::class.java)
        val info = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(info)
        val total = info.totalMem.coerceAtLeast(0L)
        val avail = info.availMem.coerceAtLeast(0L)
        return MemorySnapshot(
            totalBytes = total,
            availableBytes = avail,
            usedBytes = (total - avail).coerceAtLeast(0L),
            thresholdBytes = info.threshold.coerceAtLeast(0L),
            isLowMemory = info.lowMemory,
        )
    }

    companion object {
        fun thermalLabel(status: Int): String = when (status) {
            PowerManager.THERMAL_STATUS_NONE -> "Nominal"
            PowerManager.THERMAL_STATUS_LIGHT -> "Light"
            PowerManager.THERMAL_STATUS_MODERATE -> "Moderate"
            PowerManager.THERMAL_STATUS_SEVERE -> "Severe"
            PowerManager.THERMAL_STATUS_CRITICAL -> "Critical"
            PowerManager.THERMAL_STATUS_EMERGENCY -> "Emergency"
            PowerManager.THERMAL_STATUS_SHUTDOWN -> "Shutdown Risk"
            else -> "Unknown"
        }
    }
}
