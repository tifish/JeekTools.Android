package com.jeektools.sync

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Minimal identity pair used to filter already-known or user-ignored LAN servers. */
data class LanServerIdentity(
    val serverId: String = "",
    val fingerprint: String = "",
) {
    fun matches(otherServerId: String, otherFingerprint: String): Boolean {
        val idMatch = serverId.isNotBlank() && otherServerId.isNotBlank() &&
            serverId.equals(otherServerId, ignoreCase = true)
        val fpMatch = fingerprint.isNotBlank() && otherFingerprint.isNotBlank() &&
            fingerprint.equals(otherFingerprint, ignoreCase = true)
        return idMatch || fpMatch
    }
}

/**
 * Pure filtering logic for unpaired LAN discovery: excludes any server already paired (active
 * or known via Mesh directory) and any server previously declined by the user.
 */
fun filterDiscoverableLanServers(
    discovered: List<DiscoveredLanServer>,
    knownServers: List<LanServerIdentity>,
    ignoredServers: List<LanServerIdentity>,
): List<DiscoveredLanServer> = discovered.filter { candidate ->
    val isKnown = knownServers.any { it.matches(candidate.serverId, candidate.fingerprint) }
    if (isKnown) return@filter false
    val isIgnored = ignoredServers.any { it.matches(candidate.serverId, candidate.fingerprint) }
    !isIgnored
}

/**
 * Pure cooldown gate for foreground-triggered LAN discovery checks.
 * Once an automatic check runs, subsequent automatic checks are skipped until [cooldownMs] has
 * elapsed; manual user scans can record or reset the cooldown.
 */
class LanDiscoveryCooldownGate(
    initialCooldownMs: Long = DEFAULT_COOLDOWN_MS,
    private val clockMs: () -> Long,
) {
    companion object {
        const val DEFAULT_COOLDOWN_MS: Long = 5 * 60 * 1000L
    }

    @Volatile
    var cooldownMs: Long = initialCooldownMs.coerceAtLeast(0L)
        private set

    private val lastCheckAtMs = AtomicLong(0L)
    private val checkCounter = AtomicInteger(0)
    private val skipCounter = AtomicInteger(0)

    val checkCount: Int get() = checkCounter.get()
    val skipCount: Int get() = skipCounter.get()
    val lastCheckAt: Long get() = lastCheckAtMs.get()

    fun remainingMs(): Long {
        val last = lastCheckAtMs.get()
        if (last <= 0L) return 0L
        val elapsed = clockMs() - last
        return (cooldownMs - elapsed).coerceAtLeast(0L)
    }

    fun tryAcquireAutoCheck(): Boolean {
        if (remainingMs() > 0L) {
            skipCounter.incrementAndGet()
            return false
        }
        lastCheckAtMs.set(clockMs())
        checkCounter.incrementAndGet()
        return true
    }

    fun markCheckedNow() {
        lastCheckAtMs.set(clockMs())
    }

    fun reset() {
        lastCheckAtMs.set(0L)
    }

    fun setCooldownMs(valueMs: Long?) {
        cooldownMs = valueMs?.coerceAtLeast(0L) ?: DEFAULT_COOLDOWN_MS
    }
}
