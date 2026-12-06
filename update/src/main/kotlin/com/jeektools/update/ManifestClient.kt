package com.jeektools.update

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetches and parses fixed-URL release manifests in parallel across CNB and GitHub.
 */
object ManifestClient {
    fun parseManifest(
        jsonText: String,
        primaryApkUrl: String,
        fallbackApkUrls: List<String>,
    ): UpdateInfo? {
        val json = JSONObject(jsonText)
        val versionCode = json.optInt("version", 0)
        if (versionCode <= 0) return null
        val displayVersion = json.optString("displayVersion").trim().ifEmpty { "v$versionCode" }
        val notes = json.optString("notes").trim()
        val size = json.optLong("size", 0L)
        val rawSha = json.optString("sha256").trim().removePrefix("sha256:").trim()
        return UpdateInfo(
            versionCode = versionCode,
            versionName = displayVersion,
            notes = notes,
            apkUrl = primaryApkUrl,
            sizeBytes = size,
            sha256 = rawSha.ifEmpty { null },
            fallbackApkUrls = fallbackApkUrls,
        )
    }

    suspend fun fetchLatest(
        sources: List<ReleaseSource>,
        userAgent: String,
        timeoutMs: Int = 5_000,
        graceMs: Long = 400L,
    ): UpdateInfo? = fetchLatestFromSources(
        sources = sources,
        fetcher = { url -> httpGet(url, userAgent, timeoutMs) },
        graceMs = graceMs,
    )

    suspend fun fetchLatestFromSources(
        sources: List<ReleaseSource>,
        fetcher: (String) -> String,
        graceMs: Long = 400L,
    ): UpdateInfo? = withContext(Dispatchers.IO) {
        if (sources.isEmpty()) return@withContext null
        coroutineScope {
            val pending = sources.map { source ->
                source to async {
                    runCatching {
                        val others = sources.filter { it != source }.map { it.apkUrl }
                        parseManifest(fetcher(source.manifestUrl), source.apkUrl, others)
                    }.getOrNull()
                }
            }.toMutableList()

            var best: UpdateInfo? = null
            var graceJob: Job? = null
            try {
                while (pending.isNotEmpty()) {
                    val winner = select<Pair<ReleaseSource, UpdateInfo?>?> {
                        for (entry in pending) {
                            entry.second.onAwait { info ->
                                pending.remove(entry)
                                entry.first to info
                            }
                        }
                        graceJob?.onJoin { null }
                    } ?: break

                    val info = winner.second
                    if (info != null) {
                        if (best == null || info.versionCode > best.versionCode) best = info
                        if (graceJob == null && pending.isNotEmpty()) {
                            if (graceMs <= 0L) break
                            graceJob = launch { delay(graceMs) }
                        }
                    }
                }
            } finally {
                graceJob?.cancel()
                pending.forEach { it.second.cancel() }
            }
            best
        }
    }

    private fun httpGet(url: String, userAgent: String, timeoutMs: Int): String {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("User-Agent", userAgent)
            setRequestProperty("Accept", "application/json")
        }
        try {
            if (connection.responseCode !in 200..299) error("HTTP ${connection.responseCode}")
            return connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }
}
