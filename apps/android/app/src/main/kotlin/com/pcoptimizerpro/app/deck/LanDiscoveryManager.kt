package com.pcoptimizerpro.app.deck

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import com.pcoptimizerpro.app.core.OptCoreBridge
import com.pcoptimizerpro.app.core.ValidatedEndpoint
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Opaque pre-authentication LAN beacon.
 * By design, this contains ZERO device name, hostname, or OS metadata (CWE-348 protection).
 * Human-readable metadata is fetched strictly inside an authenticated mTLS 1.3 session.
 */
data class DiscoveryBeacon(
    val endpointHost: String,
    val port: Int,
    val protocolVersion: Int,
    val fingerprintPrefix: String,
    val discoveredVia: DiscoveryTransport,
    val seenAtEpochMs: Long,
) {
    val endpointKey: String
        get() = "$endpointHost:$port"
}

enum class DiscoveryTransport(val label: String) {
    MDNS("mDNS"),
    UDP_BROADCAST("UDP Fallback"),
}

/**
 * Pure Kotlin parser for opaque UDP discovery beacons (port 49492).
 * Explicitly ignores any untrusted name/hostname/os/label fields prior to mTLS 1.3 handshake.
 */
object DiscoveryBeaconParser {

    const val UDP_DISCOVERY_PORT = 49492
    const val MIN_SCAN_INTERVAL_MS = 3_000L
    private const val MAX_BEACON_BYTES = 512
    private val HEX_PREFIX_REGEX = Regex("^[0-9a-fA-F]{8,16}$")

    fun parseUdpPayload(
        rawBytes: ByteArray,
        length: Int,
        senderHost: String,
        nowMs: Long = System.currentTimeMillis(),
    ): DiscoveryBeacon? {
        if (length <= 0 || length > MAX_BEACON_BYTES) return null
        val text = String(rawBytes, 0, length, StandardCharsets.UTF_8).trim()
        val obj = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return null

        val protocolVersion = obj["v"]?.jsonPrimitive?.intOrNull ?: return null
        if (protocolVersion != 1) return null

        val port = obj["port"]?.jsonPrimitive?.intOrNull ?: return null
        if (OptCoreBridge.validateManualHost(formatHostPort(senderHost, port)).isFailure) return null

        val fpPrefix = obj["fp"]?.jsonPrimitive?.content?.lowercase().orEmpty()
        if (!HEX_PREFIX_REGEX.matches(fpPrefix)) return null

        // Intentionally ignore any "name", "hostname", "os", "label", or "alias" keys (CWE-348).
        return DiscoveryBeacon(
            endpointHost = senderHost,
            port = port,
            protocolVersion = protocolVersion,
            fingerprintPrefix = fpPrefix.uppercase(),
            discoveredVia = DiscoveryTransport.UDP_BROADCAST,
            seenAtEpochMs = nowMs,
        )
    }

    private fun formatHostPort(host: String, port: Int): String =
        if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
}

/**
 * Discovers ApexOpt PC endpoints over LAN via NsdManager mDNS (`_apexopt._tcp.`) and
 * rate-limited UDP broadcast fallback on port 49492.
 * Never surfaces unauthenticated device names.
 */
class LanDiscoveryManager(private val context: Context) {

    companion object {
        const val MDNS_SERVICE_TYPE = "_apexopt._tcp."
        private const val UDP_LISTEN_WINDOW_MS = 4_000
    }

    private val _beacons = MutableStateFlow<List<DiscoveryBeacon>>(emptyList())
    val beacons: StateFlow<List<DiscoveryBeacon>> = _beacons.asStateFlow()

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    private var lastScanStartMs: Long = 0L
    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    fun startMdnsDiscovery() {
        val now = System.currentTimeMillis()
        if (now - lastScanStartMs < DiscoveryBeaconParser.MIN_SCAN_INTERVAL_MS && _isScanning.value) {
            return
        }
        stopMdnsDiscovery()
        lastScanStartMs = now
        _beacons.value = emptyList()

        val manager = context.getSystemService(NsdManager::class.java) ?: return
        nsdManager = manager

        runCatching {
            val wifi = context.applicationContext.getSystemService(WifiManager::class.java)
            multicastLock = wifi?.createMulticastLock("apexopt-mdns-lock")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                _isScanning.value = true
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_apexopt._tcp")) return
                runCatching {
                    @Suppress("DEPRECATION")
                    manager.resolveService(
                        serviceInfo,
                        object : NsdManager.ResolveListener {
                            override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = Unit

                            override fun onServiceResolved(info: NsdServiceInfo) {
                                @Suppress("DEPRECATION")
                                val hostAddr = info.host?.hostAddress ?: return
                                val port = info.port
                                if (port !in 1..65535) return
                                val fpAttr = info.attributes["fp"]
                                    ?.toString(StandardCharsets.UTF_8)
                                    ?.take(12)
                                    ?.uppercase()
                                    ?.filter { it in '0'..'9' || it in 'A'..'F' }
                                    .orEmpty()
                                    .ifEmpty { "UNVERIFIED" }

                                // Do NOT copy info.serviceName into any displayed field (CWE-348).
                                recordBeacon(
                                    DiscoveryBeacon(
                                        endpointHost = hostAddr,
                                        port = port,
                                        protocolVersion = 1,
                                        fingerprintPrefix = fpAttr,
                                        discoveredVia = DiscoveryTransport.MDNS,
                                        seenAtEpochMs = System.currentTimeMillis(),
                                    ),
                                )
                            }
                        },
                    )
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit

            override fun onDiscoveryStopped(serviceType: String) {
                _isScanning.value = false
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                _isScanning.value = false
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                _isScanning.value = false
            }
        }

        discoveryListener = listener
        runCatching {
            manager.discoverServices(MDNS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        }.onFailure {
            stopMdnsDiscovery()
        }
    }

    suspend fun runUdpFallbackScan(): List<DiscoveryBeacon> = withContext(Dispatchers.IO) {
        val discovered = mutableListOf<DiscoveryBeacon>()
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket(null).apply {
                reuseAddress = true
                soTimeout = 500
                bind(InetSocketAddress(DiscoveryBeaconParser.UDP_DISCOVERY_PORT))
            }
            val deadline = System.currentTimeMillis() + UDP_LISTEN_WINDOW_MS
            val buf = ByteArray(1024)
            while (System.currentTimeMillis() < deadline) {
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                    val senderHost = packet.address?.hostAddress ?: continue
                    val beacon = DiscoveryBeaconParser.parseUdpPayload(
                        rawBytes = packet.data,
                        length = packet.length,
                        senderHost = senderHost,
                    )
                    if (beacon != null) {
                        recordBeacon(beacon)
                        discovered += beacon
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    // Timeout tick; continue until listen window expires.
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            // Port may be restricted or already bound.
        } finally {
            runCatching { socket?.close() }
        }
        discovered
    }

    fun stopMdnsDiscovery() {
        val listener = discoveryListener
        discoveryListener = null
        if (listener != null) {
            runCatching { nsdManager?.stopServiceDiscovery(listener) }
        }
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        }
        multicastLock = null
        _isScanning.value = false
    }

    fun validateManualEndpoint(raw: String): Result<ValidatedEndpoint> =
        OptCoreBridge.validateManualHost(raw)

    private fun recordBeacon(beacon: DiscoveryBeacon) {
        val current = _beacons.value.associateBy { it.endpointKey }.toMutableMap()
        current[beacon.endpointKey] = beacon
        _beacons.value = current.values.sortedByDescending { it.seenAtEpochMs }
    }
}
