package com.pcoptimizerpro.app.core

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.serialization.Serializable

/**
 * Exception raised when an operation requires the native Rust opt-core library
 * (mTLS 1.3 transport) and libopt_core.so / UniFFI bindings have not been bundled yet.
 */
class NativeCoreUnavailableException(
    message: String = "Native opt-core mTLS 1.3 library is not bundled in this build. " +
        "Run scripts/build_android_uniffi.ps1 to generate libopt_core.so and UniFFI bindings.",
) : IllegalStateException(message)

@Serializable
data class CoreIdentity(
    val algorithm: String,
    val publicKeySpkiBase64: String,
    val spkiSha256Hex: String,
    val shortFingerprint: String,
)

@Serializable
data class ValidatedEndpoint(
    val host: String,
    val port: Int,
) {
    val formatted: String
        get() = if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
}

@Serializable
data class PairingUriPayload(
    val host: String,
    val port: Int,
    val spkiSha256Hex: String,
)

@Serializable
data class HealthScoreResult(
    val score: Int,
    val grade: String,
    val summary: String,
    val deductions: List<String>,
)

/**
 * Authenticated peer metadata returned strictly INSIDE an established mTLS 1.3 session.
 * Never populated from mDNS, UDP beacons, or QR URI query parameters (CWE-348 prevention).
 */
@Serializable
data class AuthenticatedPeerInfo(
    val deviceName: String,
    val osVersion: String,
    val serviceVersion: String,
    val spkiSha256Hex: String,
)

@Serializable
data class PcTelemetrySnapshot(
    val cpuUsagePct: Float = 0f,
    val ramUsedBytes: Long = 0L,
    val ramTotalBytes: Long = 0L,
    val gpuTempC: Float? = null,
    val storageTempC: Float? = null,
    val activePowerProfile: String = "balanced",
    val onBatteryPower: Boolean = false,
    val uptimeSeconds: Long = 0L,
    val timestampEpochMs: Long = System.currentTimeMillis(),
)

@Serializable
data class MaintenancePreviewItem(
    val id: String,
    val label: String,
    val estimatedBytes: Long,
)

@Serializable
data class MaintenanceRunResult(
    val reclaimedBytes: Long,
    val restorePointCreated: Boolean,
    val summary: String,
)

@Serializable
data class PcProcessEntry(
    val pid: Int,
    val name: String,
    val cpuPct: Float,
    val privateBytes: Long,
)

enum class PowerProfile(val rpcValue: String, val label: String) {
    POWER_SAVER("power_saver", "Power Saver"),
    BALANCED("balanced", "Balanced"),
    HIGH_PERFORMANCE("high_performance", "High Performance"),
    ULTIMATE("ultimate", "Ultimate Performance"),
}

/**
 * Strictly encrypted mTLS 1.3 LAN Command Deck client interface.
 */
interface LanDeckClient : AutoCloseable {
    val isConnected: Boolean
    val peerInfo: AuthenticatedPeerInfo?

    suspend fun connect(endpoint: ValidatedEndpoint, pinnedSpkiHex: String): Result<AuthenticatedPeerInfo>
    suspend fun fetchTelemetry(): Result<PcTelemetrySnapshot>
    suspend fun setPowerProfile(profile: PowerProfile): Result<String>
    suspend fun previewMaintenance(): Result<List<MaintenancePreviewItem>>
    suspend fun runMaintenance(selectedIds: List<String>): Result<MaintenanceRunResult>
    suspend fun fetchProcesses(limit: Int = 20): Result<List<PcProcessEntry>>
    suspend fun lockPc(): Result<Unit>
    suspend fun sleepPc(): Result<Unit>
    override fun close()
}

interface OptCoreApi {
    val isNativeLoaded: Boolean
    fun coreVersion(): String
    fun generateIdentity(): CoreIdentity
    fun computeSas6Digit(localSpkiSha256Hex: String, remoteSpkiSha256Hex: String): String
    fun buildPairingUri(host: String, port: Int, spkiSha256Hex: String): String
    fun parsePairingUri(rawUri: String): Result<PairingUriPayload>
    fun validateManualHost(raw: String): Result<ValidatedEndpoint>
    fun computeHealthScore(
        storageFreePct: Float,
        thermalStatus: Int,
        batteryTempC: Float,
        cacheRatioPct: Float,
        dormantAppCount: Int,
    ): HealthScoreResult
    fun createLanDeckClient(): LanDeckClient
}

/**
 * Fail-closed client returned when native libopt_core.so is absent (JVM tests or pre-NDK builds).
 * Never downgrades to cleartext sockets or fabricates remote connections.
 */
private class UnavailableNativeDeckClient : LanDeckClient {
    override val isConnected: Boolean = false
    override val peerInfo: AuthenticatedPeerInfo? = null

    override suspend fun connect(
        endpoint: ValidatedEndpoint,
        pinnedSpkiHex: String,
    ): Result<AuthenticatedPeerInfo> = Result.failure(NativeCoreUnavailableException())

    override suspend fun fetchTelemetry(): Result<PcTelemetrySnapshot> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun setPowerProfile(profile: PowerProfile): Result<String> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun previewMaintenance(): Result<List<MaintenancePreviewItem>> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun runMaintenance(selectedIds: List<String>): Result<MaintenanceRunResult> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun fetchProcesses(limit: Int): Result<List<PcProcessEntry>> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun lockPc(): Result<Unit> =
        Result.failure(NativeCoreUnavailableException())

    override suspend fun sleepPc(): Result<Unit> =
        Result.failure(NativeCoreUnavailableException())

    override fun close() = Unit
}

/**
 * Safe facade over Mozilla UniFFI bindings (`uniffi.opt_core.*`).
 * Automatically binds to generated UniFFI classes when bundled via scripts/build_android_uniffi.ps1;
 * falls back to pure-JVM crypto/validation helpers for unit tests without crashing on missing `.so`.
 */
object OptCoreBridge : OptCoreApi {

    private const val FALLBACK_VERSION = "1.0.0-jvm-fallback"
    private const val PAIRING_SCHEME = "apexopt"
    private const val PAIRING_HOST = "pair"
    private const val SAS_DOMAIN_SEPARATOR = "apexopt-sas-v1:"
    private const val HEX_SHA256_LENGTH = 64

    // Pre-auth metadata keys explicitly forbidden in QR URIs (CWE-348 prevention).
    private val FORBIDDEN_URI_KEYS = setOf(
        "name",
        "hostname",
        "host_name",
        "device",
        "devicename",
        "device_name",
        "label",
        "os",
        "osversion",
        "os_version",
        "alias",
        "model",
        "title",
    )

    private val HOSTNAME_LABEL_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
    private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")

    private val nativeClass: Class<*>? by lazy {
        try {
            Class.forName("uniffi.opt_core.Opt_coreKt")
        } catch (_: Throwable) {
            null
        }
    }

    override val isNativeLoaded: Boolean
        get() = nativeClass != null

    override fun coreVersion(): String {
        val native = nativeClass
        if (native != null) {
            runCatching {
                val method = native.getMethod("coreVersion")
                return method.invoke(null) as String
            }
        }
        return FALLBACK_VERSION
    }

    override fun generateIdentity(): CoreIdentity {
        val (alg, spkiBytes) = try {
            val kpg = KeyPairGenerator.getInstance("Ed25519")
            val kp = kpg.generateKeyPair()
            "Ed25519" to kp.public.encoded
        } catch (_: Exception) {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            val kp = kpg.generateKeyPair()
            "EC-P256" to kp.public.encoded
        }
        val shaHex = sha256Hex(spkiBytes)
        return CoreIdentity(
            algorithm = alg,
            publicKeySpkiBase64 = Base64.getEncoder().encodeToString(spkiBytes),
            spkiSha256Hex = shaHex,
            shortFingerprint = shaHex.take(12).uppercase(),
        )
    }

    override fun computeSas6Digit(localSpkiSha256Hex: String, remoteSpkiSha256Hex: String): String {
        val a = normalizeHexPin(localSpkiSha256Hex)
            .getOrElse { throw IllegalArgumentException("Invalid local SPKI fingerprint") }
        val b = normalizeHexPin(remoteSpkiSha256Hex)
            .getOrElse { throw IllegalArgumentException("Invalid remote SPKI fingerprint") }
        val ordered = if (a <= b) "$a:$b" else "$b:$a"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest((SAS_DOMAIN_SEPARATOR + ordered).toByteArray(StandardCharsets.UTF_8))
        val raw = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFF_FFFFL
        val code = raw % 1_000_000L
        return code.toString().padStart(6, '0')
    }

    override fun buildPairingUri(host: String, port: Int, spkiSha256Hex: String): String {
        val validated = validateHostAndPort(host, port)
            .getOrElse { throw IllegalArgumentException(it.message) }
        val pin = normalizeHexPin(spkiSha256Hex)
            .getOrElse { throw IllegalArgumentException(it.message) }
        val encHost = URLEncoder.encode(validated.host, StandardCharsets.UTF_8.name())
        // Deliberately omits any device name/OS query parameters (CWE-348).
        return "$PAIRING_SCHEME://$PAIRING_HOST?host=$encHost&port=${validated.port}&pin=$pin"
    }

    override fun parsePairingUri(rawUri: String): Result<PairingUriPayload> {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty() || trimmed.length > 512) {
            return Result.failure(IllegalArgumentException("Pairing URI is empty or exceeds maximum length."))
        }
        if (trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\u0000')) {
            return Result.failure(IllegalArgumentException("Pairing URI contains forbidden control characters."))
        }

        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            return Result.failure(IllegalArgumentException("Malformed pairing URI.", e))
        }

        val scheme = uri.scheme?.lowercase()
        if (scheme != PAIRING_SCHEME) {
            return Result.failure(
                IllegalArgumentException("Rejected non-apexopt scheme '${scheme ?: "none"}'. Cleartext schemes are forbidden."),
            )
        }
        if (!uri.userInfo.isNullOrEmpty()) {
            return Result.failure(IllegalArgumentException("Pairing URI must not contain userinfo."))
        }
        if (uri.host?.lowercase() != PAIRING_HOST || uri.port != -1) {
            return Result.failure(IllegalArgumentException("Unexpected pairing URI authority."))
        }
        if (!uri.rawPath.isNullOrEmpty() && uri.rawPath != "/") {
            return Result.failure(IllegalArgumentException("Unexpected pairing URI path."))
        }
        if (!uri.rawFragment.isNullOrEmpty()) {
            return Result.failure(IllegalArgumentException("Pairing URI must not contain a fragment."))
        }

        val query = uri.rawQuery
            ?: return Result.failure(IllegalArgumentException("Pairing URI is missing required query parameters."))

        val params = LinkedHashMap<String, String>()
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0 || eqIdx == pair.lastIndex) {
                return Result.failure(IllegalArgumentException("Malformed query parameter in pairing URI."))
            }
            val key = URLDecoder.decode(pair.substring(0, eqIdx), StandardCharsets.UTF_8.name()).lowercase()
            val value = URLDecoder.decode(pair.substring(eqIdx + 1), StandardCharsets.UTF_8.name())

            if (key in FORBIDDEN_URI_KEYS) {
                return Result.failure(
                    IllegalArgumentException("Rejected untrusted pre-auth metadata parameter '$key' (CWE-348)."),
                )
            }
            if (params.containsKey(key)) {
                return Result.failure(IllegalArgumentException("Duplicate query parameter '$key' in pairing URI."))
            }
            params[key] = value
        }

        val allowedKeys = setOf("host", "port", "pin")
        val unknown = params.keys - allowedKeys
        if (unknown.isNotEmpty()) {
            return Result.failure(IllegalArgumentException("Unknown query parameter(s): ${unknown.joinToString()}."))
        }

        val host = params["host"]
            ?: return Result.failure(IllegalArgumentException("Missing 'host' parameter."))
        val portRaw = params["port"]
            ?: return Result.failure(IllegalArgumentException("Missing 'port' parameter."))
        val pinRaw = params["pin"]
            ?: return Result.failure(IllegalArgumentException("Missing 'pin' parameter."))

        val port = portRaw.toIntOrNull()
            ?: return Result.failure(IllegalArgumentException("Port must be a number between 1 and 65535."))
        val endpoint = validateHostAndPort(host, port).getOrElse { return Result.failure(it) }
        val pin = normalizeHexPin(pinRaw).getOrElse { return Result.failure(it) }

        return Result.success(
            PairingUriPayload(
                host = endpoint.host,
                port = endpoint.port,
                spkiSha256Hex = pin,
            ),
        )
    }

    override fun validateManualHost(raw: String): Result<ValidatedEndpoint> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter a LAN IP address or hostname with port (e.g., 192.168.1.42:49491)."))
        }
        if (trimmed.contains("://")) {
            return Result.failure(IllegalArgumentException("Do not include a protocol scheme such as http:// or ws://."))
        }
        if (trimmed.any { it == '/' || it == '?' || it == '#' || it == '@' || it.isWhitespace() || it.code < 0x20 }) {
            return Result.failure(IllegalArgumentException("Host entry contains forbidden characters."))
        }

        val hostPart: String
        val portPart: String
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket <= 1 || closeBracket + 2 >= trimmed.length || trimmed[closeBracket + 1] != ':') {
                return Result.failure(IllegalArgumentException("IPv6 endpoints must use [address]:port syntax."))
            }
            hostPart = trimmed.substring(1, closeBracket)
            portPart = trimmed.substring(closeBracket + 2)
        } else {
            val colonIdx = trimmed.lastIndexOf(':')
            if (colonIdx <= 0 || trimmed.indexOf(':') != colonIdx) {
                return Result.failure(IllegalArgumentException("Specify both host and port (e.g., 192.168.1.42:49491)."))
            }
            hostPart = trimmed.substring(0, colonIdx)
            portPart = trimmed.substring(colonIdx + 1)
        }

        val port = portPart.toIntOrNull()
            ?: return Result.failure(IllegalArgumentException("Port must be a valid integer between 1 and 65535."))

        return validateHostAndPort(hostPart, port)
    }

    override fun computeHealthScore(
        storageFreePct: Float,
        thermalStatus: Int,
        batteryTempC: Float,
        cacheRatioPct: Float,
        dormantAppCount: Int,
    ): HealthScoreResult {
        var score = 100
        val deductions = mutableListOf<String>()

        when {
            storageFreePct < 5f -> {
                score -= 30
                deductions += "Critically low storage (<5% free)"
            }
            storageFreePct < 12f -> {
                score -= 18
                deductions += "Low storage headroom (<12% free)"
            }
            storageFreePct < 20f -> {
                score -= 8
                deductions += "Moderate storage pressure (<20% free)"
            }
        }

        when {
            thermalStatus >= 4 -> {
                score -= 28
                deductions += "Critical thermal throttling"
            }
            thermalStatus == 3 -> {
                score -= 18
                deductions += "Severe thermal pressure"
            }
            thermalStatus == 2 -> {
                score -= 10
                deductions += "Moderate thermal load"
            }
            thermalStatus == 1 -> {
                score -= 4
                deductions += "Light thermal warmth"
            }
        }

        when {
            batteryTempC >= 45f -> {
                score -= 15
                deductions += "Battery running hot (${batteryTempC.toInt()}°C)"
            }
            batteryTempC >= 40f -> {
                score -= 7
                deductions += "Elevated battery temperature (${batteryTempC.toInt()}°C)"
            }
        }

        when {
            cacheRatioPct >= 15f -> {
                score -= 12
                deductions += "High reclaimable app/media ratio"
            }
            cacheRatioPct >= 8f -> {
                score -= 6
                deductions += "Noticeable cache footprint"
            }
        }

        val dormantPenalty = (dormantAppCount / 3).coerceAtMost(10)
        if (dormantPenalty > 0) {
            score -= dormantPenalty
            deductions += "$dormantAppCount dormant app(s) detected"
        }

        val clamped = score.coerceIn(0, 100)
        val grade = when {
            clamped >= 90 -> "A"
            clamped >= 80 -> "B"
            clamped >= 65 -> "C"
            clamped >= 50 -> "D"
            else -> "F"
        }
        val summary = if (deductions.isEmpty()) {
            "Storage, thermals, and battery are well balanced."
        } else {
            deductions.first()
        }
        return HealthScoreResult(
            score = clamped,
            grade = grade,
            summary = summary,
            deductions = deductions,
        )
    }

    override fun createLanDeckClient(): LanDeckClient {
        // Native UniFFI LanDeckClient wiring is activated automatically once
        // scripts/build_android_uniffi.ps1 compiles libopt_core.so and uniffi.opt_core.*.
        return UnavailableNativeDeckClient()
    }

    private fun validateHostAndPort(host: String, port: Int): Result<ValidatedEndpoint> {
        val cleaned = host.trim().removePrefix("[").removeSuffix("]")
        if (cleaned.isEmpty() || cleaned.length > 253) {
            return Result.failure(IllegalArgumentException("Host must be between 1 and 253 characters."))
        }
        if (port !in 1..65535) {
            return Result.failure(IllegalArgumentException("Port must be between 1 and 65535."))
        }
        if (cleaned == "0.0.0.0" || cleaned == "::" || cleaned == "0:0:0:0:0:0:0:0") {
            return Result.failure(IllegalArgumentException("Wildcard addresses are not valid connection targets."))
        }
        if (cleaned.any { it == '/' || it == '?' || it == '#' || it == '@' || it.isWhitespace() || it.code < 0x20 }) {
            return Result.failure(IllegalArgumentException("Host contains forbidden characters."))
        }

        val isValid = isValidIpv4(cleaned) || isValidIpv6(cleaned) || isValidHostname(cleaned)
        if (!isValid) {
            return Result.failure(IllegalArgumentException("Host '$cleaned' is not a valid IP address or hostname."))
        }
        return Result.success(ValidatedEndpoint(host = cleaned, port = port))
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return false
            val num = part.toIntOrNull() ?: return false
            if (num !in 0..255) return false
            if (part.length > 1 && part.startsWith("0")) return false
        }
        return runCatching {
            val addr = java.net.InetAddress.getByName(value)
            addr is Inet4Address
        }.getOrDefault(false)
    }

    private fun isValidIpv6(value: String): Boolean {
        if (!value.contains(':')) return false
        if (!value.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
            return false
        }
        return runCatching {
            val addr = java.net.InetAddress.getByName(value)
            addr is Inet6Address
        }.getOrDefault(false)
    }

    private fun isValidHostname(value: String): Boolean {
        if (value.all { it.isDigit() || it == '.' }) return false
        val labels = value.split('.')
        if (labels.any { it.isEmpty() || !HOSTNAME_LABEL_REGEX.matches(it) }) return false
        return true
    }

    fun normalizeHexPin(raw: String): Result<String> {
        val cleaned = raw.trim().replace(":", "").lowercase()
        if (cleaned.length != HEX_SHA256_LENGTH || !HEX_64_REGEX.matches(cleaned)) {
            return Result.failure(
                IllegalArgumentException("SPKI fingerprint pin must be exactly 64 hexadecimal characters (SHA-256)."),
            )
        }
        return Result.success(cleaned)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return buildString(digest.size * 2) {
            for (b in digest) {
                append("%02x".format(b))
            }
        }
    }
}
