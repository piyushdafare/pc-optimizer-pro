package com.pcoptimizerpro.app

import com.pcoptimizerpro.app.adapter.CacheTrimResult
import com.pcoptimizerpro.app.adapter.PorterCacheAdapter
import com.pcoptimizerpro.app.adapter.PowerUserAdapterManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PowerUserAdapterTest {

    @Test
    fun optInIsDisabledByDefaultAndRefusesExecutionUntilDisclosureAccepted() {
        var executed = false
        val porter = PorterCacheAdapter(
            commandRunner = {
                executed = true
                0
            },
            availableCheck = { true },
            permissionCheck = { true },
        )
        val manager = PowerUserAdapterManager(backingAdapter = porter)

        assertFalse(manager.featureEnabled)
        assertFalse(manager.disclosureAccepted)

        val blocked = manager.trimSystemCaches(1024L * 1024L)
        assertTrue(blocked is CacheTrimResult.Unavailable)
        assertFalse(executed)

        // Attempting to enable without accepting disclosure must stay disabled.
        manager.setOptInEnabled(enabled = true, userAcceptedDisclosure = false)
        assertFalse(manager.featureEnabled)
        assertFalse(executed)
    }

    @Test
    fun rejectsNonPositiveOrOversizedTargetBytesAndRunsFixedArgvArray() {
        var lastCmd: Array<String>? = null
        val porter = PorterCacheAdapter(
            commandRunner = { cmd ->
                lastCmd = cmd
                0
            },
            availableCheck = { true },
            permissionCheck = { true },
        )
        val manager = PowerUserAdapterManager(backingAdapter = porter)
        manager.setOptInEnabled(enabled = true, userAcceptedDisclosure = true)

        assertTrue(manager.trimSystemCaches(0L) is CacheTrimResult.Rejected)
        assertTrue(manager.trimSystemCaches(-512L) is CacheTrimResult.Rejected)
        assertTrue(
            manager.trimSystemCaches(PorterCacheAdapter.MAX_TRIM_REQUEST_BYTES + 1L) is CacheTrimResult.Rejected,
        )

        val ok = manager.trimSystemCaches(500_000_000L)
        assertTrue(ok is CacheTrimResult.Success)
        assertArrayEquals(arrayOf("pm", "trim-caches", "500000000"), lastCmd)
        assertEquals(500_000_000L, (ok as CacheTrimResult.Success).requestedBytes)
    }
}
