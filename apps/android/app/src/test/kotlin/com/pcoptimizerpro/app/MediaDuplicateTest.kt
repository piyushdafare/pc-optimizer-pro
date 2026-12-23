package com.pcoptimizerpro.app

import com.pcoptimizerpro.app.storage.DuplicateDetector
import com.pcoptimizerpro.app.storage.MediaSource
import com.pcoptimizerpro.app.storage.ScannableMediaFile
import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaDuplicateTest {

    private fun mediaFile(id: String, sizeBytes: Long, modifiedMs: Long): ScannableMediaFile {
        return ScannableMediaFile(
            id = id,
            displayName = "$id.jpg",
            uriString = "content://media/$id",
            sizeBytes = sizeBytes,
            lastModifiedMs = modifiedMs,
            mimeType = "image/jpeg",
            source = MediaSource.MEDIA_STORE,
        )
    }

    @Test
    fun groupsExactDuplicatesAndExcludesSingletonsAndSameSizeDifferentBytes() {
        val contents = mapOf(
            "a1" to "identical-photo-bytes".toByteArray(),
            "a2" to "identical-photo-bytes".toByteArray(),
            "a3" to "identical-photo-bytes".toByteArray(),
            "diff" to "DIFFERENT-photo-bytes".toByteArray(), // same length as identical-photo-bytes
            "unique" to "unique".toByteArray(),
            "zero" to ByteArray(0),
        )

        val files = listOf(
            mediaFile("a1", contents["a1"]!!.size.toLong(), modifiedMs = 3_000L),
            mediaFile("a2", contents["a2"]!!.size.toLong(), modifiedMs = 1_000L),
            mediaFile("a3", contents["a3"]!!.size.toLong(), modifiedMs = 2_000L),
            mediaFile("diff", contents["diff"]!!.size.toLong(), modifiedMs = 4_000L),
            mediaFile("unique", contents["unique"]!!.size.toLong(), modifiedMs = 5_000L),
            mediaFile("zero", 0L, modifiedMs = 6_000L),
        )

        var streamOpens = 0
        val groups = DuplicateDetector.findDuplicates(files) { file ->
            streamOpens++
            contents[file.id]?.let { ByteArrayInputStream(it) }
        }

        // Size-bucket pre-filter must skip "unique" and "zero" completely.
        assertEquals(4, streamOpens)
        assertEquals(1, groups.size)

        val group = groups.single()
        assertEquals(listOf("a2", "a3", "a1"), group.files.map { it.id })
        assertEquals(contents["a1"]!!.size.toLong() * 2L, group.reclaimableBytes)

        val summary = DuplicateDetector.summarize(
            files = files,
            duplicateGroups = groups,
            largeThresholdBytes = 100L,
            nowMs = 999L,
        )
        assertEquals(6, summary.scannedCount)
        assertEquals(contents["a1"]!!.size.toLong() * 2L, summary.totalReclaimableBytes)
        assertTrue(summary.largeFiles.isEmpty())
    }

    @Test
    fun sortsMultipleDuplicateGroupsByReclaimableBytesDescending() {
        val small = ByteArray(10) { 1 }
        val large = ByteArray(100) { 2 }
        val map = mapOf("s1" to small, "s2" to small, "l1" to large, "l2" to large)
        val files = listOf(
            mediaFile("s1", 10L, 1L),
            mediaFile("s2", 10L, 2L),
            mediaFile("l1", 100L, 1L),
            mediaFile("l2", 100L, 2L),
        )

        val groups = DuplicateDetector.findDuplicates(files) { ByteArrayInputStream(map[it.id]!!) }
        assertEquals(2, groups.size)
        assertEquals(100L, groups[0].reclaimableBytes)
        assertEquals(10L, groups[1].reclaimableBytes)
    }
}
