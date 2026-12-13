package com.jeektools.sync

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Strongly-typed node entry in a decentralized mesh peer directory.
 * Shared semantics with JeekTools.NET (JeekTools.Sync.MeshNodeEntry).
 */
data class MeshNodeEntry(
    val deviceId: String,
    val name: String,
    val platform: String,
    val role: String,
    val pin: String,
    val lanHosts: List<String>,
    val publicHost: String,
    val updatedAt: Long,
    val introducedBy: String = "",
)

data class MeshTypedMergeResult(
    val directory: Map<String, MeshNodeEntry>,
    val revoked: Map<String, Long>,
    val discoveredConnectablePeers: List<MeshNodeEntry>,
    val newlyRevokedDeviceIds: List<String>,
)

/**
 * Pure cryptographic and merge helpers for decentralized mesh authorization and peer directory gossip.
 * Shared wire semantics with JeekTools.NET (JeekTools.Sync.MeshTrust).
 */
object MeshTrust {
    const val MAX_DIRECTORY_ENTRIES = 64
    const val MAX_REVOKED_ENTRIES = 128
    const val MAX_ACCEPTED_KEYS = 4
    const val MAX_LAN_ENDPOINTS = 8

    private val hex64Regex = Regex("[0-9a-fA-F]{64}")
    private val hex32Regex = Regex("[0-9a-fA-F]{32}")
    private val deviceIdRegex = Regex("[a-zA-Z0-9_-]{1,64}")
    private val serviceRegex = Regex("[a-zA-Z0-9_-]{1,32}")
    private val random = SecureRandom()

    fun isValidHex64(value: String?) = value != null && hex64Regex.matches(value)
    fun isValidHex32(value: String?) = value != null && hex32Regex.matches(value)
    fun normalizeHex64(value: String?) = if (isValidHex64(value)) value!!.lowercase() else ""
    fun normalizeHex32(value: String?) = if (isValidHex32(value)) value!!.lowercase() else ""
    fun isValidDeviceId(value: String?) = value != null && deviceIdRegex.matches(value)
    fun isValidService(value: String?) = value != null && serviceRegex.matches(value)

    fun generateKeyHex(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun generateIdHex(): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = ((Character.digit(hex[i * 2], 16) shl 4) + Character.digit(hex[i * 2 + 1], 16)).toByte()
        }
        return out
    }

    fun computeAuthProof(
        meshKeyHex: String,
        nonce: String,
        clientDeviceId: String,
        serverPin: String,
        service: String = "jeek",
    ): String {
        require(isValidHex64(meshKeyHex)) { "Invalid mesh key" }
        require(isValidHex64(nonce)) { "Invalid mesh challenge nonce" }
        require(isValidDeviceId(clientDeviceId)) { "Invalid client device id" }
        require(isValidHex64(serverPin)) { "Invalid server fingerprint" }
        require(isValidService(service)) { "Invalid service domain" }

        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(hexToBytes(meshKeyHex), "HmacSHA256"))
        val payload = "${service.lowercase()}-mesh-auth-v1:${nonce.lowercase()}:$clientDeviceId:${serverPin.lowercase()}"
        val digest = mac.doFinal(payload.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun verifyAuthProof(
        meshKeysHex: Iterable<String>,
        nonce: String,
        clientDeviceId: String,
        serverPin: String,
        proof: String,
        service: String = "jeek",
    ): Boolean {
        if (!isValidHex64(proof) || !isValidHex64(nonce) || !isValidDeviceId(clientDeviceId)
            || !isValidHex64(serverPin) || !isValidService(service)
        ) {
            return false
        }
        val provided = hexToBytes(proof)
        val message = "${service.lowercase()}-mesh-auth-v1:${nonce.lowercase()}:$clientDeviceId:${serverPin.lowercase()}"
            .toByteArray(Charsets.UTF_8)
        for (hex in meshKeysHex) {
            if (!isValidHex64(hex)) continue
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(hexToBytes(hex), "HmacSHA256"))
            val expected = mac.doFinal(message)
            if (MessageDigest.isEqual(expected, provided)) return true
        }
        return false
    }

    fun isValidHostPort(hostPort: String?): Boolean {
        if (hostPort.isNullOrBlank()) return false
        val text = hostPort.trim()
        if (text.length !in 3..260 || text.any { it.isWhitespace() } || '/' in text) return false
        val host: String
        val portText: String
        if (text.startsWith('[')) {
            val close = text.indexOf(']')
            if (close <= 1 || close >= text.length - 2 || text[close + 1] != ':') return false
            host = text.substring(1, close)
            portText = text.substring(close + 2)
        } else {
            val colon = text.lastIndexOf(':')
            if (colon <= 0 || text.indexOf(':') != colon) return false
            host = text.substring(0, colon)
            portText = text.substring(colon + 1)
        }
        val port = portText.toIntOrNull() ?: return false
        return host.length in 1..253 && port in 1..65535
    }

    fun isConnectable(entry: MeshNodeEntry): Boolean =
        isValidHex64(entry.pin) && (entry.lanHosts.any(::isValidHostPort) || isValidHostPort(entry.publicHost))

    fun sanitizeTypedEntry(raw: MeshNodeEntry): MeshNodeEntry {
        val id = raw.deviceId.trim()
        val name = raw.name.trim().take(100).ifEmpty { id.take(8) }
        val platform = raw.platform.let { if (it in setOf("windows", "android", "linux", "macos")) it else "windows" }
        val role = raw.role.let { if (it in setOf("server", "phone", "viewer", "peer")) it else "peer" }
        val pin = normalizeHex64(raw.pin)
        val seenLan = linkedSetOf<String>()
        val lan = mutableListOf<String>()
        for (host in raw.lanHosts) {
            val cleaned = host.trim()
            if (isValidHostPort(cleaned) && seenLan.add(cleaned.lowercase()) && lan.size < MAX_LAN_ENDPOINTS) {
                lan += cleaned
            }
        }
        val pub = raw.publicHost.trim().takeIf(::isValidHostPort).orEmpty()
        val introducer = raw.introducedBy.trim().take(100)
        return MeshNodeEntry(
            deviceId = id,
            name = name,
            platform = platform,
            role = role,
            pin = pin,
            lanHosts = lan,
            publicHost = pub,
            updatedAt = maxOf(0L, raw.updatedAt),
            introducedBy = introducer,
        )
    }

    fun mergeTypedDirectory(
        localDirectory: Map<String, MeshNodeEntry>,
        localRevoked: Map<String, Long>,
        remoteDirectory: Iterable<MeshNodeEntry>?,
        remoteRevoked: Map<String, Long>?,
        localDeviceId: String,
        introducerName: String,
    ): MeshTypedMergeResult {
        var mergedRevoked = linkedMapOf<String, Long>()
        for ((k, v) in localRevoked) {
            if (isValidDeviceId(k) && v > 0L) mergedRevoked[k] = v
        }

        val newlyRevoked = mutableListOf<String>()
        if (remoteRevoked != null) {
            for ((k, ts) in remoteRevoked) {
                if (!isValidDeviceId(k) || k == localDeviceId || ts <= 0L) continue
                val old = mergedRevoked[k] ?: 0L
                if (ts > old) {
                    mergedRevoked[k] = ts
                    if (old == 0L) newlyRevoked += k
                }
            }
        }

        if (mergedRevoked.size > MAX_REVOKED_ENTRIES) {
            val trimmed = linkedMapOf<String, Long>()
            mergedRevoked.entries.sortedByDescending { it.value }.take(MAX_REVOKED_ENTRIES)
                .forEach { trimmed[it.key] = it.value }
            mergedRevoked = trimmed
        }

        val mergedDir = linkedMapOf<String, MeshNodeEntry>()
        for ((k, v) in localDirectory) {
            if (!isValidDeviceId(k)) continue
            mergedDir[k] = sanitizeTypedEntry(v.copy(deviceId = k))
        }

        val discovered = mutableListOf<MeshNodeEntry>()
        if (remoteDirectory != null) {
            for (raw in remoteDirectory) {
                val id = raw.deviceId.trim()
                if (!isValidDeviceId(id) || id == localDeviceId) continue
                val incoming = sanitizeTypedEntry(raw.copy(deviceId = id))
                val revokedAt = mergedRevoked[id] ?: 0L
                if (revokedAt > 0L && incoming.updatedAt <= revokedAt) continue

                val existing = mergedDir[id]
                if (existing == null) {
                    if (mergedDir.size >= MAX_DIRECTORY_ENTRIES) continue
                    val withIntro = if (incoming.introducedBy.isEmpty() && introducerName.isNotEmpty()) {
                        incoming.copy(introducedBy = introducerName)
                    } else {
                        incoming
                    }
                    mergedDir[id] = withIntro
                    if (isConnectable(withIntro)) discovered += withIntro
                } else if (incoming.updatedAt > existing.updatedAt
                    || (existing.pin.isEmpty() && incoming.pin.isNotEmpty())
                ) {
                    val keepIntro = incoming.introducedBy.ifEmpty { existing.introducedBy.ifEmpty { introducerName } }
                    val updated = incoming.copy(introducedBy = keepIntro)
                    mergedDir[id] = updated
                    if (isConnectable(updated)) discovered += updated
                }
            }
        }

        for (key in mergedDir.keys.toList()) {
            if (key == localDeviceId) continue
            val revokedAt = mergedRevoked[key] ?: 0L
            val entryUpdated = mergedDir[key]?.updatedAt ?: 0L
            if (revokedAt > 0L && entryUpdated <= revokedAt) {
                mergedDir.remove(key)
                if (key !in newlyRevoked) newlyRevoked += key
            }
        }

        return MeshTypedMergeResult(mergedDir, mergedRevoked, discovered, newlyRevoked)
    }

    // ---- JSONObject helpers (used by JeekMusic and dynamic JSON protocols) ----

    data class MergeResult(
        val directory: JSONObject,
        val revoked: JSONObject,
        val discoveredConnectablePeers: List<JSONObject>,
        val newlyRevokedDeviceIds: List<String>,
    )

    fun mergeDirectory(
        localDirectory: JSONObject,
        localRevoked: JSONObject,
        remoteDirectory: JSONObject?,
        remoteRevoked: JSONObject?,
        localDeviceId: String,
        introducerName: String,
    ): MergeResult {
        var mergedRevoked = JSONObject()
        for (key in localRevoked.keys()) {
            if (isValidDeviceId(key)) mergedRevoked.put(key, localRevoked.optLong(key, 0L))
        }

        val newlyRevoked = mutableListOf<String>()
        if (remoteRevoked != null) {
            for (key in remoteRevoked.keys()) {
                if (!isValidDeviceId(key) || key == localDeviceId) continue
                val ts = remoteRevoked.optLong(key, 0L)
                if (ts <= 0L) continue
                val old = mergedRevoked.optLong(key, 0L)
                if (ts > old) {
                    mergedRevoked.put(key, ts)
                    if (old == 0L) newlyRevoked += key
                }
            }
        }

        if (mergedRevoked.length() > MAX_REVOKED_ENTRIES) {
            val top = mergedRevoked.keys().asSequence()
                .map { it to mergedRevoked.optLong(it, 0L) }
                .sortedByDescending { it.second }
                .take(MAX_REVOKED_ENTRIES)
                .toList()
            mergedRevoked = JSONObject()
            for ((k, v) in top) mergedRevoked.put(k, v)
        }

        val mergedDir = JSONObject()
        for (key in localDirectory.keys()) {
            if (!isValidDeviceId(key)) continue
            val obj = localDirectory.optJSONObject(key) ?: continue
            mergedDir.put(key, sanitizeEntry(key, obj))
        }

        val discovered = mutableListOf<JSONObject>()
        if (remoteDirectory != null) {
            for (id in remoteDirectory.keys()) {
                if (!isValidDeviceId(id) || id == localDeviceId) continue
                val raw = remoteDirectory.optJSONObject(id) ?: continue
                val incoming = sanitizeEntry(id, raw)
                val incomingUpdated = incoming.optLong("updatedAt", 0L)
                val revokedAt = mergedRevoked.optLong(id, 0L)
                if (revokedAt > 0L && incomingUpdated <= revokedAt) continue

                val existing = mergedDir.optJSONObject(id)
                if (existing == null) {
                    if (mergedDir.length() >= MAX_DIRECTORY_ENTRIES) continue
                    if (incoming.optString("introducedBy").isEmpty() && introducerName.isNotEmpty()) {
                        incoming.put("introducedBy", introducerName)
                    }
                    mergedDir.put(id, incoming)
                    if (isConnectable(incoming)) discovered += JSONObject(incoming.toString())
                } else {
                    val oldUpdated = existing.optLong("updatedAt", 0L)
                    val oldPin = existing.optString("pin")
                    val newPin = incoming.optString("pin")
                    if (incomingUpdated > oldUpdated || (oldPin.isEmpty() && newPin.isNotEmpty())) {
                        if (incoming.optString("introducedBy").isEmpty()) {
                            val keepIntroducer = existing.optString("introducedBy").ifEmpty { introducerName }
                            if (keepIntroducer.isNotEmpty()) incoming.put("introducedBy", keepIntroducer)
                        }
                        mergedDir.put(id, incoming)
                        if (isConnectable(incoming)) discovered += JSONObject(incoming.toString())
                    }
                }
            }
        }

        for (key in mergedDir.keys().asSequence().toList()) {
            if (key == localDeviceId) continue
            val revokedAt = mergedRevoked.optLong(key, 0L)
            val entryUpdated = mergedDir.optJSONObject(key)?.optLong("updatedAt", 0L) ?: 0L
            if (revokedAt > 0L && entryUpdated <= revokedAt) {
                mergedDir.remove(key)
                if (key !in newlyRevoked) newlyRevoked += key
            }
        }

        return MergeResult(mergedDir, mergedRevoked, discovered, newlyRevoked)
    }

    fun isValidEndpoint(ep: JSONObject?): Boolean {
        if (ep == null) return false
        val host = ep.optString("host").trim()
        val port = ep.optLong("port", 0L)
        return host.length in 1..253 && port in 1L..65535L
    }

    fun isConnectable(entry: JSONObject): Boolean {
        if (!isValidHex64(entry.optString("pin"))) return false
        val lan = entry.optJSONArray("lanEndpoints")
        var hasLan = false
        if (lan != null) {
            for (i in 0 until lan.length()) {
                if (isValidEndpoint(lan.optJSONObject(i))) {
                    hasLan = true
                    break
                }
            }
        }
        val hasExt = isValidEndpoint(entry.optJSONObject("externalEndpoint"))
        return hasLan || hasExt
    }

    fun sanitizeEntry(deviceId: String, raw: JSONObject): JSONObject {
        val name = raw.optString("name").trim().take(100).ifEmpty { deviceId.take(8) }
        val platform = raw.optString("platform").let { if (it in setOf("windows", "android", "linux", "macos")) it else "windows" }
        val pin = normalizeHex64(raw.optString("pin"))
        val lan = JSONArray()
        raw.optJSONArray("lanEndpoints")?.let { arr ->
            var count = 0
            for (i in 0 until arr.length()) {
                val ep = arr.optJSONObject(i) ?: continue
                if (isValidEndpoint(ep) && count < MAX_LAN_ENDPOINTS) {
                    lan.put(JSONObject().put("host", ep.getString("host").trim()).put("port", ep.getInt("port")))
                    count++
                }
            }
        }
        val ext = raw.optJSONObject("externalEndpoint")?.takeIf(::isValidEndpoint)?.let {
            JSONObject().put("host", it.getString("host").trim()).put("port", it.getInt("port"))
        }
        val result = JSONObject()
            .put("deviceId", deviceId)
            .put("name", name)
            .put("platform", platform)
            .put("pin", pin)
            .put("lanEndpoints", lan)
            .put("updatedAt", maxOf(0L, raw.optLong("updatedAt", 0L)))
        if (ext != null) result.put("externalEndpoint", ext)
        val introducer = raw.optString("introducedBy").trim().take(100)
        if (introducer.isNotEmpty()) result.put("introducedBy", introducer)
        val role = raw.optString("role").trim()
        if (role in setOf("server", "phone", "viewer", "peer")) result.put("role", role)
        return result
    }
}
