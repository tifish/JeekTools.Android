package com.jeektools.sync

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanDiscoveryTest {
    @Test
    fun probeAndDiscoverRoundTripOverLoopback() {
        val fp = MeshTrust.generateKeyHex()
        DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).use { serverSocket ->
            val port = serverSocket.localPort
            serverSocket.soTimeout = 3000
            val responder = Thread {
                val buf = ByteArray(2048)
                repeat(2) {
                    val pkt = DatagramPacket(buf, buf.size)
                    serverSocket.receive(pkt)
                    val req = JSONObject(String(pkt.data, pkt.offset, pkt.length, Charsets.UTF_8))
                    val type = req.optString("type")
                    val nonce = req.optString("nonce")
                    val reply = when (type) {
                        "probe" -> JSONObject()
                            .put("type", "reply")
                            .put("service", "jeektest")
                            .put("name", "PC")
                            .put("fp", fp)
                            .put("port", 12345)
                            .put("hosts", JSONArray().put("192.168.1.5:12345"))
                            .put("nonce", nonce)
                        else -> JSONObject()
                            .put("type", "discover_reply")
                            .put("service", "jeektest")
                            .put("serverId", "srv-1")
                            .put("name", "PC")
                            .put("fp", fp)
                            .put("port", 12345)
                            .put("hosts", JSONArray().put("192.168.1.5:12345"))
                            .put("lanPairing", true)
                            .put("nonce", nonce)
                    }.toString().toByteArray(Charsets.UTF_8)
                    serverSocket.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                }
            }.apply { start() }

            val endpoints = LanDiscovery.probeLanEndpoints(
                service = "jeektest",
                fingerprint = fp,
                timeoutMs = 2000,
                discoveryPort = port,
                targetAddress = InetAddress.getLoopbackAddress(),
            )
            assertTrue(endpoints.any { it.host == "192.168.1.5" && it.port == 12345 })

            val servers = LanDiscovery.discoverLanServers(
                service = "jeektest",
                timeoutMs = 2000,
                discoveryPort = port,
                targetAddress = InetAddress.getLoopbackAddress(),
            )
            assertEquals(1, servers.size)
            assertEquals("srv-1", servers[0].serverId)
            assertEquals(fp.uppercase(), servers[0].fingerprint)
            assertEquals("192.168.1.5:12345", servers[0].hosts.first())
            responder.join(2000)
        }
    }

    @Test
    fun cooldownGateAndServerFilterWork() {
        var now = 10_000L
        val gate = LanDiscoveryCooldownGate(initialCooldownMs = 60_000L, clockMs = { now })
        assertTrue(gate.tryAcquireAutoCheck())
        assertFalse(gate.tryAcquireAutoCheck())
        assertEquals(1, gate.checkCount)
        assertEquals(1, gate.skipCount)
        now += 60_000L
        assertTrue(gate.tryAcquireAutoCheck())

        val s1 = DiscoveredLanServer("id-1", "PC1", "a".repeat(64), 9000, listOf("192.168.1.2:9000"))
        val s2 = DiscoveredLanServer("id-2", "PC2", "b".repeat(64), 9000, listOf("192.168.1.3:9000"))
        val s3 = DiscoveredLanServer("id-3", "PC3", "c".repeat(64), 9000, listOf("192.168.1.4:9000"))

        val filtered = filterDiscoverableLanServers(
            discovered = listOf(s1, s2, s3),
            knownServers = listOf(LanServerIdentity(serverId = "id-1")),
            ignoredServers = listOf(LanServerIdentity(fingerprint = "B".repeat(64))),
        )
        assertEquals(listOf(s3), filtered)
    }
}
