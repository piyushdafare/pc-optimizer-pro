package com.pcoptimizerpro.app

import com.pcoptimizerpro.app.core.OptCoreBridge
import com.pcoptimizerpro.app.deck.DiscoveryBeaconParser
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingSecurityTest {

    private val validPinA = "a".repeat(64)
    private val validPinB = "b".repeat(64)

    @Test
    fun pairingUriRoundTripOmitsDeviceNameAndValidatesPin() {
        val uri = OptCoreBridge.buildPairingUri("192.168.1.42", 49491, validPinA)
        assertFalse(uri.contains("name=", ignoreCase = true))

        val parsed = OptCoreBridge.parsePairingUri(uri)
        assertTrue(parsed.isSuccess)
        val payload = parsed.getOrThrow()
        assertEquals("192.168.1.42", payload.host)
        assertEquals(49491, payload.port)
        assertEquals(validPinA, payload.spkiSha256Hex)
    }

    @Test
    fun rejectsCleartextSchemesAndInjectedPreAuthNameParams() {
        val cleartext = "http://192.168.1.42:49491/pair?pin=$validPinA"
        assertTrue(OptCoreBridge.parsePairingUri(cleartext).isFailure)

        val injectedName = "apexopt://pair?host=192.168.1.42&port=49491&pin=$validPinA&name=SpoofedPC"
        val err = OptCoreBridge.parsePairingUri(injectedName).exceptionOrNull()
        assertNotNull(err)
        assertTrue(err!!.message!!.contains("CWE-348"))

        val injectedHostname = "apexopt://pair?host=192.168.1.42&port=49491&pin=$validPinA&hostname=Evil"
        assertTrue(OptCoreBridge.parsePairingUri(injectedHostname).isFailure)

        val shortPin = "apexopt://pair?host=192.168.1.42&port=49491&pin=deadbeef"
        assertTrue(OptCoreBridge.parsePairingUri(shortPin).isFailure)

        val duplicateParam = "apexopt://pair?host=192.168.1.42&host=10.0.0.1&port=49491&pin=$validPinA"
        assertTrue(OptCoreBridge.parsePairingUri(duplicateParam).isFailure)
    }

    @Test
    fun validatesManualHostsAndRejectsWildcardsOrSchemes() {
        assertTrue(OptCoreBridge.validateManualHost("192.168.1.10:49491").isSuccess)
        assertTrue(OptCoreBridge.validateManualHost("[fe80::1]:49491").isSuccess)
        assertTrue(OptCoreBridge.validateManualHost("workstation.local:49491").isSuccess)

        assertTrue(OptCoreBridge.validateManualHost("http://192.168.1.10:49491").isFailure)
        assertTrue(OptCoreBridge.validateManualHost("0.0.0.0:49491").isFailure)
        assertTrue(OptCoreBridge.validateManualHost("192.168.1.10:0").isFailure)
        assertTrue(OptCoreBridge.validateManualHost("192.168.1.10:70000").isFailure)
        assertTrue(OptCoreBridge.validateManualHost("999.999.1.1:49491").isFailure)
        assertTrue(OptCoreBridge.validateManualHost("192.168.1.10").isFailure)
    }

    @Test
    fun sas6DigitIsSymmetricAndSixDigits() {
        val ab = OptCoreBridge.computeSas6Digit(validPinA, validPinB)
        val ba = OptCoreBridge.computeSas6Digit(validPinB, validPinA)
        assertEquals(6, ab.length)
        assertTrue(ab.all { it.isDigit() })
        assertEquals(ab, ba)
    }

    @Test
    fun udpBeaconParserProducesOpaqueBeaconAndIgnoresSpoofedName() {
        val raw = """{"v":1,"port":49491,"fp":"abcdef012345","name":"FakeBankPC","os":"Win95"}"""
            .toByteArray(StandardCharsets.UTF_8)
        val beacon = DiscoveryBeaconParser.parseUdpPayload(raw, raw.size, "192.168.1.50", 1234L)
        assertNotNull(beacon)
        assertEquals("192.168.1.50", beacon!!.endpointHost)
        assertEquals(49491, beacon.port)
        assertEquals("ABCDEF012345", beacon.fingerprintPrefix)
        assertFalse(beacon.toString().contains("FakeBankPC"))
    }
}
