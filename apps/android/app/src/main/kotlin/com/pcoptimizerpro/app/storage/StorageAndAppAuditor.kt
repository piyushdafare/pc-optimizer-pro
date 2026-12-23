package com.pcoptimizerpro.app.storage

import android.app.AppOpsManager
import android.app.usage.StorageStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Process
import android.os.storage.StorageManager
import android.provider.Settings
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class VolumeStorageSummary(
    val totalBytes: Long,
    val freeBytes: Long,
    val usedBytes: Long,
    val totalCacheBytes: Long,
    val hasUsageAccess: Boolean,
) {
    val freePercent: Float
        get() = if (totalBytes > 0L) (freeBytes.toFloat() / totalBytes.toFloat()) * 100f else 0f
}

data class AuditedAppEntry(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val appBytes: Long,
    val dataBytes: Long,
    val cacheBytes: Long,
    val lastTimeUsedMs: Long,
    val inactiveDays: Long?,
) {
    val totalBytes: Long
        get() = appBytes + dataBytes + cacheBytes
}

data class StorageAuditReport(
    val volume: VolumeStorageSummary,
    val apps: List<AuditedAppEntry>,
    val scannedAtEpochMs: Long,
)

/**
 * Honest Android storage & dormant-app auditor powered strictly by official
 * StorageStatsManager and UsageStatsManager APIs.
 * Requests user-granted Usage Access via Settings.ACTION_USAGE_ACCESS_SETTINGS.
 */
class StorageAndAppAuditor(private val context: Context) {

    fun hasUsageStatsPermission(): Boolean {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = appOps.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            context.packageName,
        )
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun usageAccessSettingsIntent(): Intent {
        return Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun openAppDetailsIntent(packageName: String): Intent {
        return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    suspend fun runAudit(dormantDaysThreshold: Int = 60): StorageAuditReport =
        withContext(Dispatchers.IO) {
            val storageStats = context.getSystemService(StorageStatsManager::class.java)
            val usageStats = context.getSystemService(UsageStatsManager::class.java)
            val pm = context.packageManager
            val hasUsage = hasUsageStatsPermission()
            val nowMs = System.currentTimeMillis()
            val uuid = StorageManager.UUID_DEFAULT

            val totalBytes = runCatching { storageStats?.getTotalBytes(uuid) ?: 0L }.getOrDefault(0L)
            val freeBytes = runCatching { storageStats?.getFreeBytes(uuid) ?: 0L }.getOrDefault(0L)
            val usedBytes = (totalBytes - freeBytes).coerceAtLeast(0L)

            if (!hasUsage || storageStats == null) {
                return@withContext StorageAuditReport(
                    volume = VolumeStorageSummary(
                        totalBytes = totalBytes,
                        freeBytes = freeBytes,
                        usedBytes = usedBytes,
                        totalCacheBytes = 0L,
                        hasUsageAccess = hasUsage,
                    ),
                    apps = emptyList(),
                    scannedAtEpochMs = nowMs,
                )
            }

            val lookbackStart = nowMs - TimeUnit.DAYS.toMillis(365)
            val usageMap = runCatching {
                usageStats?.queryAndAggregateUsageStats(lookbackStart, nowMs).orEmpty()
            }.getOrDefault(emptyMap())

            val installed = runCatching {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            }.getOrDefault(emptyList())

            val entries = mutableListOf<AuditedAppEntry>()
            var totalCache = 0L

            for (appInfo in installed) {
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val stats = runCatching {
                    storageStats.queryStatsForPackage(uuid, appInfo.packageName, Process.myUserHandle())
                }.getOrNull() ?: continue

                totalCache += stats.cacheBytes
                val lastUsed = usageMap[appInfo.packageName]?.lastTimeUsed ?: 0L
                val inactiveDays = if (lastUsed > 0L && nowMs >= lastUsed) {
                    TimeUnit.MILLISECONDS.toDays(nowMs - lastUsed)
                } else {
                    null
                }
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(appInfo.packageName)

                entries += AuditedAppEntry(
                    packageName = appInfo.packageName,
                    label = label,
                    isSystemApp = isSystem,
                    appBytes = stats.appBytes,
                    dataBytes = stats.dataBytes,
                    cacheBytes = stats.cacheBytes,
                    lastTimeUsedMs = lastUsed,
                    inactiveDays = inactiveDays,
                )
            }

            entries.sortByDescending { it.totalBytes }

            StorageAuditReport(
                volume = VolumeStorageSummary(
                    totalBytes = totalBytes,
                    freeBytes = freeBytes,
                    usedBytes = usedBytes,
                    totalCacheBytes = totalCache,
                    hasUsageAccess = true,
                ),
                apps = entries.filter { !it.isSystemApp || it.cacheBytes > 10L * 1024L * 1024L },
                scannedAtEpochMs = nowMs,
            )
        }

    fun filterDormantApps(
        apps: List<AuditedAppEntry>,
        thresholdDays: Int,
    ): List<AuditedAppEntry> {
        return apps
            .filter { !it.isSystemApp }
            .filter { entry -> entry.inactiveDays != null && entry.inactiveDays >= thresholdDays }
            .sortedByDescending { it.inactiveDays ?: 0L }
    }
}
