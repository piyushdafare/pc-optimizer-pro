package com.pcoptimizerpro.app.deck

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.pcoptimizerpro.app.core.CoreIdentity
import com.pcoptimizerpro.app.core.OptCoreBridge
import com.pcoptimizerpro.app.ui.theme.ThemeMode
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable
data class PinnedPeerRecord(
    val id: String,
    val host: String,
    val port: Int,
    val spkiSha256Hex: String,
    val verifiedDeviceName: String,
    val verifiedOsVersion: String,
    val pairedAtEpochMs: Long,
) {
    val shortFingerprint: String
        get() = spkiSha256Hex.take(12).uppercase()
}

@Serializable
data class CleanupHistoryEntry(
    val id: String,
    val timestampEpochMs: Long,
    val sourceLabel: String,
    val filesDeleted: Int,
    val bytesReclaimed: Long,
)

@Serializable
data class AppPreferencesState(
    val themeModeName: String = ThemeMode.DARK.name,
    val dynamicColorEnabled: Boolean = false,
    val powerUserAdapterEnabled: Boolean = false,
    val powerUserDisclosureAccepted: Boolean = false,
) {
    val themeMode: ThemeMode
        get() = runCatching { ThemeMode.valueOf(themeModeName) }.getOrDefault(ThemeMode.DARK)
}

/**
 * AndroidKeyStore AES-256-GCM encrypted TOFU peer store, local identity store,
 * preferences, and cleanup history audit log.
 * Avoids deprecated wrapper dependencies while keeping all keys non-exportable inside AndroidKeyStore.
 */
class PairingStore(context: Context) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "apexopt_tofu_store_aes_gcm_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128

        private const val PREFS_NAME = "apexopt_encrypted_store"
        private const val KEY_IDENTITY = "enc_local_identity"
        private const val KEY_PEERS = "enc_pinned_peers"
        private const val KEY_HISTORY = "enc_cleanup_history"
        private const val KEY_PREFS = "enc_app_prefs"
    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    private fun getOrCreateMasterKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun writeEncrypted(prefKey: String, plaintext: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
        val payload = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, payload, 0, iv.size)
        System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
        val encoded = Base64.encodeToString(payload, Base64.NO_WRAP)
        prefs.edit().putString(prefKey, encoded).apply()
    }

    private fun readEncrypted(prefKey: String): String? {
        val encoded = prefs.getString(prefKey, null) ?: return null
        return runCatching {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            if (payload.size <= GCM_IV_BYTES) return null
            val iv = payload.copyOfRange(0, GCM_IV_BYTES)
            val ciphertext = payload.copyOfRange(GCM_IV_BYTES, payload.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8)
        }.getOrNull()
    }

    fun getOrCreateIdentity(): CoreIdentity {
        val cached = readEncrypted(KEY_IDENTITY)?.let {
            runCatching { json.decodeFromString<CoreIdentity>(it) }.getOrNull()
        }
        if (cached != null) return cached
        val created = OptCoreBridge.generateIdentity()
        writeEncrypted(KEY_IDENTITY, json.encodeToString(created))
        return created
    }

    fun loadPinnedPeers(): List<PinnedPeerRecord> {
        val raw = readEncrypted(KEY_PEERS) ?: return emptyList()
        return runCatching { json.decodeFromString<List<PinnedPeerRecord>>(raw) }.getOrDefault(emptyList())
    }

    fun savePinnedPeer(peer: PinnedPeerRecord) {
        val updated = loadPinnedPeers()
            .filterNot { it.spkiSha256Hex.equals(peer.spkiSha256Hex, ignoreCase = true) } + peer
        writeEncrypted(KEY_PEERS, json.encodeToString(updated))
    }

    fun removePinnedPeer(peerId: String) {
        val updated = loadPinnedPeers().filterNot { it.id == peerId }
        writeEncrypted(KEY_PEERS, json.encodeToString(updated))
    }

    fun loadCleanupHistory(): List<CleanupHistoryEntry> {
        val raw = readEncrypted(KEY_HISTORY) ?: return emptyList()
        return runCatching { json.decodeFromString<List<CleanupHistoryEntry>>(raw) }.getOrDefault(emptyList())
    }

    fun appendCleanupHistory(entry: CleanupHistoryEntry) {
        val updated = (listOf(entry) + loadCleanupHistory()).take(50)
        writeEncrypted(KEY_HISTORY, json.encodeToString(updated))
    }

    fun loadPreferences(): AppPreferencesState {
        val raw = readEncrypted(KEY_PREFS) ?: return AppPreferencesState()
        return runCatching { json.decodeFromString<AppPreferencesState>(raw) }.getOrDefault(AppPreferencesState())
    }

    fun savePreferences(state: AppPreferencesState) {
        writeEncrypted(KEY_PREFS, json.encodeToString(state))
    }
}
