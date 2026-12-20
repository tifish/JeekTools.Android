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
        val payload = buildFlatJson(
            "type" to "probe",
            "service" to service,
            "fpPrefix" to fpPrefix,
            "nonce" to nonce,
        ).toByteArray(Charsets.UTF_8)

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
                    val obj = parseJsonObject(text) ?: continue
                    if (!obj.str("type").equals("reply", ignoreCase = true)) continue
                    if (!obj.str("service").equals(service, ignoreCase = true)) continue
                    if (obj.str("nonce") != nonce) continue
                    val replyFp = obj.str("fp").trim().lowercase(Locale.ROOT)
                    if (replyFp.isNotEmpty() && !replyFp.startsWith(fpPrefix)) continue

                    val port = obj.intVal("port")
                    val senderIp = packet.address?.hostAddress
                    if (port in 1..65535 && !senderIp.isNullOrBlank() && isPrivateLanIp(senderIp)) {
                        found += LanEndpoint(senderIp, port)
                    }
                    for (raw in obj.strList("hosts")) {
                        parseEndpoint(raw)?.let { ep ->
                            if (isPrivateLanIp(ep.host)) found += ep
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
        val payload = buildFlatJson(
            "type" to "discover",
            "service" to service,
            "nonce" to nonce,
        ).toByteArray(Charsets.UTF_8)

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
                    val obj = parseJsonObject(text) ?: continue
                    if (!obj.str("type").equals("discover_reply", ignoreCase = true)) continue
                    if (!obj.str("service").equals(service, ignoreCase = true)) continue
                    if (obj.str("nonce") != nonce) continue

                    val fp = obj.str("fp").trim().uppercase(Locale.ROOT)
                    val port = obj.intVal("port")
                    if (!MeshTrust.isValidHex64(fp) || port !in 1..65535) continue

                    val serverId = obj.str("serverId").trim()
                    val name = obj.str("name").trim().ifEmpty { defaultName }
                    val candidateHosts = LinkedHashSet<String>()
                    val senderIp = packet.address?.hostAddress
                    if (!senderIp.isNullOrBlank()) {
                        candidateHosts += "$senderIp:$port"
                    }
                    for (raw in obj.strList("hosts")) {
                        parseEndpoint(raw)?.let { ep ->
                            if (isPrivateLanIp(ep.host)) candidateHosts += ep.toHostPort()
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

    // Minimal dependency-free JSON encoder/decoder so LanDiscovery works in plain JVM unit tests
    // without requiring org.json or kotlinx.serialization on consumer test classpaths.
    private fun buildFlatJson(vararg entries: Pair<String, String>): String =
        entries.joinToString(prefix = "{", postfix = "}", separator = ",") { (k, v) ->
            "\"${escapeJson(k)}\":\"${escapeJson(v)}\""
        }

    private fun escapeJson(value: String): String {
        val sb = StringBuilder(value.length)
        for (ch in value) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) sb.append(String.format(Locale.ROOT, "\\u%04x", ch.code)) else sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun Map<String, Any?>.str(key: String): String = (this[key] as? String).orEmpty()

    private fun Map<String, Any?>.intVal(key: String): Int = (this[key] as? Number)?.toInt() ?: 0

    private fun Map<String, Any?>.strList(key: String): List<String> =
        (this[key] as? List<*>)?.mapNotNull { (it as? String)?.trim()?.takeIf(String::isNotEmpty) }.orEmpty()

    @Suppress("UNCHECKED_CAST")
    private fun parseJsonObject(text: String): Map<String, Any?>? =
        runCatching { MiniJsonParser(text).parseRootObject() }.getOrNull()

    private class MiniJsonParser(private val s: String) {
        private var pos = 0

        fun parseRootObject(): Map<String, Any?>? {
            skipWs()
            if (pos >= s.length || s[pos] != '{') return null
            val obj = parseObject()
            skipWs()
            return if (pos == s.length) obj else null
        }

        private fun skipWs() {
            while (pos < s.length && s[pos].isWhitespace()) pos++
        }

        private fun parseValue(): Any? {
            skipWs()
            if (pos >= s.length) throw IllegalArgumentException("EOF")
            return when (s[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> parseNumber()
            }
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // '{'
            skipWs()
            val map = LinkedHashMap<String, Any?>()
            if (pos < s.length && s[pos] == '}') { pos++; return map }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs()
                if (pos >= s.length || s[pos] != ':') throw IllegalArgumentException("Expected :")
                pos++
                map[key] = parseValue()
                skipWs()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated object")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> { pos++; return map }
                    else -> throw IllegalArgumentException("Unexpected char in object")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            pos++ // '['
            skipWs()
            val list = ArrayList<Any?>()
            if (pos < s.length && s[pos] == ']') { pos++; return list }
            while (true) {
                list.add(parseValue())
                skipWs()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated array")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> { pos++; return list }
                    else -> throw IllegalArgumentException("Unexpected char in array")
                }
            }
        }

        private fun parseString(): String {
            if (pos >= s.length || s[pos] != '"') throw IllegalArgumentException("Expected string")
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val ch = s[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= s.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = s[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) throw IllegalArgumentException("Bad unicode")
                                sb.append(s.substring(pos, pos + 4).toInt(16).toChar())
                                pos += 4
                            }
                            else -> throw IllegalArgumentException("Invalid escape")
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (s[pos] == '-') pos++
            while (pos < s.length && (s[pos].isDigit() || s[pos] in ".eE+-")) pos++
            val raw = s.substring(start, pos)
            return raw.toLongOrNull() ?: raw.toDouble()
        }

        private fun expect(lit: String) {
            if (!s.startsWith(lit, pos)) throw IllegalArgumentException("Expected $lit")
            pos += lit.length
        }
    }
}
