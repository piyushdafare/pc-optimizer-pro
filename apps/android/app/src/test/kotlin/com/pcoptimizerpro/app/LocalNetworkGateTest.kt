package com.pcoptimizerpro.app

import com.pcoptimizerpro.app.deck.LocalNetworkAccessState
import com.pcoptimizerpro.app.deck.LocalNetworkPermissionRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalNetworkGateTest {

    @Test
    fun api36DoesNotRequireAccessLocalNetworkPermission() {
        assertFalse(LocalNetworkPermissionRules.requiresRuntimePermission(36))
        val state = LocalNetworkPermissionRules.evaluateState(
            sdkInt = 36,
            isPermissionGranted = false,
            shouldShowRationale = false,
        )
        assertEquals(LocalNetworkAccessState.NOT_REQUIRED, state)
    }

    @Test
    fun api37RequiresRuntimePermissionAndHandlesAllStates() {
        assertTrue(LocalNetworkPermissionRules.requiresRuntimePermission(37))
        assertEquals(
            "android.permission.ACCESS_LOCAL_NETWORK",
            LocalNetworkPermissionRules.PERMISSION_ACCESS_LOCAL_NETWORK,
        )

        assertEquals(
            LocalNetworkAccessState.GRANTED,
            LocalNetworkPermissionRules.evaluateState(
                sdkInt = 37,
                isPermissionGranted = true,
                shouldShowRationale = false,
            ),
        )
        assertEquals(
            LocalNetworkAccessState.DENIED_RATIONALE_NEEDED,
            LocalNetworkPermissionRules.evaluateState(
                sdkInt = 37,
                isPermissionGranted = false,
                shouldShowRationale = true,
            ),
        )
        assertEquals(
            LocalNetworkAccessState.DENIED_FALLBACK,
            LocalNetworkPermissionRules.evaluateState(
                sdkInt = 37,
                isPermissionGranted = false,
                shouldShowRationale = false,
            ),
        )
    }
}
