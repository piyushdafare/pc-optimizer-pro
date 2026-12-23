package com.pcoptimizerpro.app.storage

import android.app.PendingIntent
import android.content.ContentUris
import android.content.Context
import android.net.Uri
import android.provider.MediaStore
import androidx.documentfile.provider.DocumentFile
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class MediaSource {
    MEDIA_STORE,
    PHOTO_PICKER,
    SAF_TREE,
}

data class ScannableMediaFile(
    val id: String,
    val displayName: String,
    val uriString: String,
    val sizeBytes: Long,
    val lastModifiedMs: Long,
    val mimeType: String,
    val source: MediaSource,
)

data class DuplicateGroup(
    val sha256Hex: String,
    val fileSizeBytes: Long,
    val files: List<ScannableMediaFile>,
) {
    val reclaimableBytes: Long
        get() = if (files.size > 1) fileSizeBytes * (files.size - 1) else 0L
}

data class MediaScanSummary(
    val scannedCount: Int,
    val duplicateGroups: List<DuplicateGroup>,
    val largeFiles: List<ScannableMediaFile>,
    val totalReclaimableBytes: Long,
    val scannedAtEpochMs: Long,
)

/**
 * Pure Kotlin, unit-testable duplicate detector using:
 * 1) Size-bucket pre-filter (zero disk reads for uniquely sized files)
 * 2) Streaming SHA-256 content hashing for exact byte-level duplicate verification
 */
object DuplicateDetector {

    private const val STREAM_BUFFER_BYTES = 64 * 1024

    fun computeSha256(stream: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        while (true) {
            val read = stream.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
        }
        return buildString(digest.digestLength * 2) {
            for (byte in digest.digest()) {
                append("%02x".format(byte))
            }
        }
    }

    fun findDuplicates(
        files: List<ScannableMediaFile>,
        openStream: (ScannableMediaFile) -> InputStream?,
    ): List<DuplicateGroup> {
        val sizeBuckets = files
            .filter { it.sizeBytes > 0L }
            .groupBy { it.sizeBytes }
            .filterValues { it.size >= 2 }

        val groups = mutableListOf<DuplicateGroup>()

        for ((sizeBytes, candidates) in sizeBuckets) {
            val byHash = LinkedHashMap<String, MutableList<ScannableMediaFile>>()
            for (file in candidates) {
                val hash = runCatching {
                    openStream(file)?.use { stream -> computeSha256(stream) }
                }.getOrNull() ?: continue
                byHash.getOrPut(hash) { mutableListOf() }.add(file)
            }
            for ((hash, matches) in byHash) {
                if (matches.size >= 2) {
                    val ordered = matches.sortedBy { it.lastModifiedMs }
                    groups += DuplicateGroup(
                        sha256Hex = hash,
                        fileSizeBytes = sizeBytes,
                        files = ordered,
                    )
                }
            }
        }

        return groups.sortedByDescending { it.reclaimableBytes }
    }

    fun summarize(
        files: List<ScannableMediaFile>,
        duplicateGroups: List<DuplicateGroup>,
        largeThresholdBytes: Long = 25L * 1024L * 1024L,
        nowMs: Long = System.currentTimeMillis(),
    ): MediaScanSummary {
        val largeFiles = files
            .filter { it.sizeBytes >= largeThresholdBytes }
            .sortedByDescending { it.sizeBytes }
        return MediaScanSummary(
            scannedCount = files.size,
            duplicateGroups = duplicateGroups,
            largeFiles = largeFiles,
            totalReclaimableBytes = duplicateGroups.sumOf { it.reclaimableBytes },
            scannedAtEpochMs = nowMs,
        )
    }
}

/**
 * Play-Policy-compliant media cleanup engine using strictly MediaStore,
 * Android Photo Picker URIs, and Storage Access Framework (OPEN_DOCUMENT_TREE).
 * Zero broad all-files storage permission required.
 */
class MediaCleanupEngine(private val context: Context) {

    suspend fun scanMediaStore(
        largeThresholdBytes: Long = 25L * 1024L * 1024L,
    ): MediaScanSummary = withContext(Dispatchers.IO) {
        val files = mutableListOf<ScannableMediaFile>()
        files += queryCollection(
            collectionUri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            fallbackMime = "image/*",
        )
        files += queryCollection(
            collectionUri = MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
            fallbackMime = "video/*",
        )

        val groups = DuplicateDetector.findDuplicates(files) { file ->
            context.contentResolver.openInputStream(Uri.parse(file.uriString))
        }
        DuplicateDetector.summarize(
            files = files,
            duplicateGroups = groups,
            largeThresholdBytes = largeThresholdBytes,
        )
    }

    suspend fun scanSelectedUris(
        uris: List<Uri>,
        source: MediaSource = MediaSource.PHOTO_PICKER,
        largeThresholdBytes: Long = 25L * 1024L * 1024L,
    ): MediaScanSummary = withContext(Dispatchers.IO) {
        val files = uris.mapNotNull { uri ->
            val doc = DocumentFile.fromSingleUri(context, uri)
            val size = doc?.length() ?: querySize(uri)
            if (size <= 0L) return@mapNotNull null
            ScannableMediaFile(
                id = uri.toString(),
                displayName = doc?.name ?: uri.lastPathSegment ?: "media_item",
                uriString = uri.toString(),
                sizeBytes = size,
                lastModifiedMs = doc?.lastModified() ?: 0L,
                mimeType = context.contentResolver.getType(uri) ?: doc?.type ?: "application/octet-stream",
                source = source,
            )
        }
        val groups = DuplicateDetector.findDuplicates(files) { file ->
            context.contentResolver.openInputStream(Uri.parse(file.uriString))
        }
        DuplicateDetector.summarize(
            files = files,
            duplicateGroups = groups,
            largeThresholdBytes = largeThresholdBytes,
        )
    }

    suspend fun scanSafTree(
        treeUri: Uri,
        largeThresholdBytes: Long = 25L * 1024L * 1024L,
        maxFiles: Int = 500,
    ): MediaScanSummary = withContext(Dispatchers.IO) {
        val root = DocumentFile.fromTreeUri(context, treeUri)
            ?: return@withContext DuplicateDetector.summarize(emptyList(), emptyList(), largeThresholdBytes)

        val collected = mutableListOf<ScannableMediaFile>()
        val queue = ArrayDeque<DocumentFile>()
        queue.add(root)

        while (queue.isNotEmpty() && collected.size < maxFiles) {
            val current = queue.removeFirst()
            for (child in current.listFiles()) {
                if (collected.size >= maxFiles) break
                if (child.isDirectory) {
                    queue.add(child)
                } else if (child.isFile && child.length() > 0L) {
                    collected += ScannableMediaFile(
                        id = child.uri.toString(),
                        displayName = child.name ?: "file",
                        uriString = child.uri.toString(),
                        sizeBytes = child.length(),
                        lastModifiedMs = child.lastModified(),
                        mimeType = child.type ?: "application/octet-stream",
                        source = MediaSource.SAF_TREE,
                    )
                }
            }
        }

        val groups = DuplicateDetector.findDuplicates(collected) { file ->
            context.contentResolver.openInputStream(Uri.parse(file.uriString))
        }
        DuplicateDetector.summarize(
            files = collected,
            duplicateGroups = groups,
            largeThresholdBytes = largeThresholdBytes,
        )
    }

    fun createMediaStoreDeleteRequest(files: List<ScannableMediaFile>): PendingIntent? {
        val uris = files
            .filter { it.source == MediaSource.MEDIA_STORE }
            .map { Uri.parse(it.uriString) }
        if (uris.isEmpty()) return null
        return MediaStore.createDeleteRequest(context.contentResolver, uris)
    }

    suspend fun deleteSafFiles(files: List<ScannableMediaFile>): Pair<Int, Long> =
        withContext(Dispatchers.IO) {
            var count = 0
            var bytes = 0L
            for (file in files.filter { it.source == MediaSource.SAF_TREE }) {
                val doc = DocumentFile.fromSingleUri(context, Uri.parse(file.uriString))
                if (doc != null && doc.delete()) {
                    count++
                    bytes += file.sizeBytes
                }
            }
            count to bytes
        }

    private fun queryCollection(collectionUri: Uri, fallbackMime: String): List<ScannableMediaFile> {
        val projection = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED,
            MediaStore.MediaColumns.MIME_TYPE,
        )
        val results = mutableListOf<ScannableMediaFile>()
        runCatching {
            context.contentResolver.query(
                collectionUri,
                projection,
                "${MediaStore.MediaColumns.SIZE} > 0",
                null,
                "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
            )?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                val nameCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)
                val modCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_MODIFIED)
                val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.MIME_TYPE)
                while (cursor.moveToNext()) {
                    val id = cursor.getLong(idCol)
                    val contentUri = ContentUris.withAppendedId(collectionUri, id)
                    results += ScannableMediaFile(
                        id = id.toString(),
                        displayName = cursor.getString(nameCol) ?: "media_$id",
                        uriString = contentUri.toString(),
                        sizeBytes = cursor.getLong(sizeCol),
                        lastModifiedMs = cursor.getLong(modCol) * 1000L,
                        mimeType = cursor.getString(mimeCol) ?: fallbackMime,
                        source = MediaSource.MEDIA_STORE,
                    )
                }
            }
        }
        return results
    }

    private fun querySize(uri: Uri): Long {
        return runCatching {
            context.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
        }.getOrDefault(0L)
    }
}
