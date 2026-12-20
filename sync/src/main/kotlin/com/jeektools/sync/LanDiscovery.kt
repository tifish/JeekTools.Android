package com.jeektools.sync

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

/** A `host:port` candidate returned by LAN discovery. */
data class LanEndpoint(val host: String, val port: Int) {
    fun toHostPort(): String = "$host:$port"
}

/** An unpaired desktop server discovered on the local network via UDP `discover`. */
data class DiscoveredLanServer(
    val serverId: String,
    val name: String,
    val fingerprint: String,
    val port: Int,
    val hosts: List<String>,
) {
    val stableKey: String
        get() = serverId.trim().ifEmpty { fingerprint.trim().uppercase(Locale.ROOT) }
}

/**
 * On-demand, zero-idle-traffic UDP LAN discovery matching `JeekTools.Sync.LanDiscoveryBeacon`.
 * Supports both:
 * 1. Paired-device IP recovery (`type="probe"` with `fpPrefix` >= 8 hex chars).
 * 2. Unpaired local LAN server discovery (`type="discover"`) for user-confirmed 3-choice pairing.
 */
object LanDiscovery {
    const val DEFAULT_PORT = 47821
    const val MULTICAST_ADDRESS = "239.255.74.75"

    /**
     * Probes the local network for an already-paired server matching [service] and [fingerprint]
     * (at least 8 hex chars). Call from an IO thread.
     */
    fun probeLanEndpoints(
        service: String,
        fingerprint: String,
        timeoutMs: Int = 800,
        discoveryPort: Int = DEFAULT_PORT,
        targetAddress: InetAddress? = null,
    ): List<LanEndpoint> {
        val fpPrefix = fingerprint.trim().lowercase(Locale.ROOT).take(16)
        if (fpPrefix.length < 8) return emptyList()

        val nonce = UUID.randomUUID().toString().replace("-", "").take(12)
        val payload = JSONObject()
            .put("type", "probe")
            .put("service", service)
            .put("fpPrefix", fpPrefix)
            .put("nonce", nonce)
            .toString()
            .toByteArray(Charsets.UTF_8)

        return runCatching {
            DatagramSocket(null).use { socket ->
                socket.reuseAddress = true
                socket.broadcast = true
                socket.bind(InetSocketAddress(0))

                sendProbePackets(socket, payload, discoveryPort, targetAddress)

                val deadline = System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(2048)
                val found = LinkedHashSet<LanEndpoint>()

                while (true) {
                    val remaining = (deadline - System.currentTimeMillis()).toInt()
                    if (remaining <= 0) break
                    socket.soTimeout = remaining
                    val packet = DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(packet)
                    } catch (_: SocketTimeoutException) {
                        break
                    }

                    val text = String(packet.data, packet.offset, packet.length, Charsets.UTF_8)
                    val obj = runCatching { JSONObject(text) }.getOrNull() ?: continue
                    if (!obj.optString("type").equals("reply", ignoreCase = true)) continue
                    if (!obj.optString("service").equals(service, ignoreCase = true)) continue
                    if (obj.optString("nonce") != nonce) continue
                    val replyFp = obj.optString("fp").trim().lowercase(Locale.ROOT)
                    if (replyFp.isNotEmpty() && !replyFp.startsWith(fpPrefix)) continue

                    val port = obj.optInt("port", 0)
                    val senderIp = packet.address?.hostAddress
                    if (port in 1..65535 && !senderIp.isNullOrBlank() && isPrivateLanIp(senderIp)) {
                        found += LanEndpoint(senderIp, port)
                    }
                    val hostsArray: JSONArray? = obj.optJSONArray("hosts")
                    if (hostsArray != null) {
                        for (i in 0 until hostsArray.length()) {
                            val raw = hostsArray.optString(i).trim()
                            parseEndpoint(raw)?.let { ep ->
                                if (isPrivateLanIp(ep.host)) found += ep
                            }
                        }
                    }
                    if (found.isNotEmpty()) break
                }

                found.toList()
            }
        }.getOrDefault(emptyList())
    }

    /**
     * Discovers unpaired desktop servers listening for [service] on the local network.
     * Call from an IO thread.
     */
    fun discoverLanServers(
        service: String,
        timeoutMs: Int = 1000,
        discoveryPort: Int = DEFAULT_PORT,
        targetAddress: InetAddress? = null,
        defaultName: String = "Desktop",
    ): List<DiscoveredLanServer> {
        val nonce = UUID.randomUUID().toString().replace("-", "").take(12)
        val payload = JSONObject()
            .put("type", "discover")
            .put("service", service)
            .put("nonce", nonce)
            .toString()
            .toByteArray(Charsets.UTF_8)

        return runCatching {
            DatagramSocket(null).use { socket ->
                socket.reuseAddress = true
                socket.broadcast = true
                socket.bind(InetSocketAddress(0))

                sendProbePackets(socket, payload, discoveryPort, targetAddress)

                val deadline = System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(2048)
                val servers = LinkedHashMap<String, DiscoveredLanServer>()

                while (true) {
                    val remaining = (deadline - System.currentTimeMillis()).toInt()
                    if (remaining <= 0) break
                    socket.soTimeout = remaining
                    val packet = DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(packet)
                    } catch (_: SocketTimeoutException) {
                        break
                    }

                    val text = String(packet.data, packet.offset, packet.length, Charsets.UTF_8)
                    val obj = runCatching { JSONObject(text) }.getOrNull() ?: continue
                    if (!obj.optString("type").equals("discover_reply", ignoreCase = true)) continue
                    if (!obj.optString("service").equals(service, ignoreCase = true)) continue
                    if (obj.optString("nonce") != nonce) continue

                    val fp = obj.optString("fp").trim().uppercase(Locale.ROOT)
                    val port = obj.optInt("port", 0)
                    if (!MeshTrust.isValidHex64(fp) || port !in 1..65535) continue

                    val serverId = obj.optString("serverId").trim()
                    val name = obj.optString("name").trim().ifEmpty { defaultName }
                    val candidateHosts = LinkedHashSet<String>()
                    val senderIp = packet.address?.hostAddress
                    if (!senderIp.isNullOrBlank()) {
                        candidateHosts += "$senderIp:$port"
                    }
                    val hostsArray: JSONArray? = obj.optJSONArray("hosts")
                    if (hostsArray != null) {
                        for (i in 0 until hostsArray.length()) {
                            val raw = hostsArray.optString(i).trim()
                            parseEndpoint(raw)?.let { ep ->
                                if (isPrivateLanIp(ep.host)) candidateHosts += ep.toHostPort()
                            }
                        }
                    }
                    if (candidateHosts.isEmpty()) continue

                    val server = DiscoveredLanServer(
                        serverId = serverId,
                        name = name,
                        fingerprint = fp,
                        port = port,
                        hosts = orderLanHosts(candidateHosts.toList()),
                    )
                    servers[server.stableKey] = server
                    if (targetAddress != null) break
                }

                servers.values.sortedBy { it.name.lowercase(Locale.ROOT) }
            }
        }.getOrDefault(emptyList())
    }

    fun parseEndpoint(raw: String): LanEndpoint? {
        val colon = raw.lastIndexOf(':')
        if (colon <= 0 || colon == raw.lastIndex) return null
        val host = raw.substring(0, colon).trim().removeSurrounding("[", "]")
        val port = raw.substring(colon + 1).trim().toIntOrNull() ?: return null
        if (host.isEmpty() || port !in 1..65535) return null
        return LanEndpoint(host, port)
    }

    /** True for RFC1918, IPv4 link-local, CGNAT (100.64.0.0/10), and loopback IPv4 addresses. */
    fun isPrivateLanIp(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        val d = parts[3].toIntOrNull() ?: return false
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 169 && b == 254) ||
            (a == 100 && b in 64..127) ||
            a == 127
    }

    /** Orders candidate `host:port` endpoints preferring physical RFC1918 LAN IPs over virtual `.1` gateways or CGNAT/loopback. */
    fun orderLanHosts(hosts: List<String>): List<String> =
        hosts.distinct().sortedBy { hostRank(it) }

    private fun hostRank(hostPort: String): Int {
        val ip = parseEndpoint(hostPort)?.host ?: return 99
        val parts = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return 50
        val (a, b, _, d) = parts
        val isVirtualGateway = d == 1
        return when {
            (a == 192 && b == 168) || a == 10 || (a == 172 && b in 16..31) -> if (isVirtualGateway) 20 else 10
            a == 100 && b in 64..127 -> 30
            a == 169 && b == 254 -> 40
            a == 127 -> 60
            else -> 70
        }
    }

    private fun sendProbePackets(
        socket: DatagramSocket,
        payload: ByteArray,
        discoveryPort: Int,
        targetAddress: InetAddress?,
    ) {
        if (targetAddress != null) {
            socket.send(DatagramPacket(payload, payload.size, targetAddress, discoveryPort))
            return
        }

        val targets = LinkedHashSet<InetAddress>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val nif = interfaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address
                    val broadcast = ia.broadcast
                    if (addr is Inet4Address && broadcast != null) {
                        targets += broadcast
                    }
                }
            }
        } catch (_: Throwable) {
            // Best effort interface enumeration.
        }
        try { targets += InetAddress.getByName("255.255.255.255") } catch (_: Throwable) {}
        try { targets += InetAddress.getByName(MULTICAST_ADDRESS) } catch (_: Throwable) {}
        for (dest in targets) {
            try {
                socket.send(DatagramPacket(payload, payload.size, dest, discoveryPort))
            } catch (_: Throwable) {
                // Ignore unreachable interface.
            }
        }
    }
}
