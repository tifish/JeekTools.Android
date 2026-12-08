package com.jeektools.sync

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshTrustTest {
    @Test
    fun authProofSeparatesServicesAndNormalizesCase() {
        val key = "a".repeat(64)
        val nonce = "b".repeat(64)
        val pinLower = "c".repeat(64)
        val pinUpper = "C".repeat(64)

        val photoProof = MeshTrust.computeAuthProof(key, nonce, "dev-1", pinUpper, service = "jeekphoto")
        val photoProofLower = MeshTrust.computeAuthProof(key, nonce, "dev-1", pinLower, service = "jeekphoto")
        val musicProof = MeshTrust.computeAuthProof(key, nonce, "dev-1", pinLower, service = "jeekmusic")

        assertEquals(photoProof, photoProofLower)
        assertTrue(MeshTrust.verifyAuthProof(listOf(key), nonce, "dev-1", pinUpper, photoProof, service = "jeekphoto"))
        assertFalse(MeshTrust.verifyAuthProof(listOf(key), nonce, "dev-1", pinUpper, photoProof, service = "jeekmusic"))
        assertTrue(MeshTrust.verifyAuthProof(listOf(key), nonce, "dev-1", pinLower, musicProof, service = "jeekmusic"))
    }

    @Test
    fun mergeTypedDirectoryDiscoversAndRevokes() {
        val pin = "D".repeat(64)
        val remote = listOf(
            MeshNodeEntry(
                deviceId = "pc-a",
                name = "Office PC",
                platform = "windows",
                role = "server",
                pin = pin,
                lanHosts = listOf("192.168.1.10:52443"),
                publicHost = "photo.example.com:52443",
                updatedAt = 200L,
            ),
            MeshNodeEntry(
                deviceId = "revoked-pc",
                name = "Old PC",
                platform = "windows",
                role = "server",
                pin = "e".repeat(64),
                lanHosts = listOf("192.168.1.20:52443"),
                publicHost = "",
                updatedAt = 100L,
            ),
        )
        val merged = MeshTrust.mergeTypedDirectory(
            localDirectory = emptyMap(),
            localRevoked = mapOf("revoked-pc" to 150L),
            remoteDirectory = remote,
            remoteRevoked = null,
            localDeviceId = "phone-1",
            introducerName = "Home PC",
        )
        assertEquals(1, merged.directory.size)
        assertEquals("Home PC", merged.directory["pc-a"]?.introducedBy)
        assertEquals(pin.lowercase(), merged.directory["pc-a"]?.pin)
        assertEquals(1, merged.discoveredConnectablePeers.size)

        val revoked = MeshTrust.mergeTypedDirectory(
            localDirectory = merged.directory,
            localRevoked = merged.revoked,
            remoteDirectory = null,
            remoteRevoked = mapOf("pc-a" to 300L),
            localDeviceId = "phone-1",
            introducerName = "Home PC",
        )
        assertFalse(revoked.directory.containsKey("pc-a"))
        assertTrue("pc-a" in revoked.newlyRevokedDeviceIds)
    }

    @Test
    fun mergeJsonDirectoryCompatibleWithJeekMusic() {
        val remoteDir = JSONObject().put(
            "pc-a",
            JSONObject()
                .put("name", "PC A")
                .put("platform", "windows")
                .put("pin", "1".repeat(64))
                .put("lanEndpoints", JSONArray().put(JSONObject().put("host", "10.0.0.5").put("port", 47820)))
                .put("updatedAt", 1000L),
        )
        val result = MeshTrust.mergeDirectory(JSONObject(), JSONObject(), remoteDir, null, "self", "PC B")
        assertTrue(result.directory.has("pc-a"))
        assertEquals(1, result.discoveredConnectablePeers.size)
        assertEquals("PC B", result.directory.getJSONObject("pc-a").getString("introducedBy"))
    }
}
