package com.jeektools.update

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Single validated APK cache and transfer coordinator for Wi-Fi prefetch and explicit installs.
 * Supports CNB + GitHub throughput probing, remembered fastest host, and automatic fallback.
 */
class UpdateDownload(
    context: Context,
    private val installer: UpdateInstaller,
    private val userAgent: String = "JeekTools.Update/1.0",
    private val customBackend: CustomUpdateBackend? = null,
) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val transfer = Mutex()
    private val _status = MutableStateFlow(UpdateDownloadStatus())
    val status = _status.asStateFlow()
    private val _wifi = MutableStateFlow(wifiNetwork())
    val wifi = _wifi.asStateFlow()
    @Volatile private var automaticConnection: HttpURLConnection? = null
    @Volatile private var automaticNetwork: Network? = null
    @Volatile private var preferredHost: String? = null
    @Volatile private var preferredExpiresAtMs: Long = 0L
    @Volatile var automaticEnabled = true
        set(value) {
            field = value
            if (!value) stopAutomatic()
        }

    init {
        connectivity.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = refresh()
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = refresh()
            override fun onLost(network: Network) {
                if (automaticNetwork == network) stopAutomatic()
                refresh()
            }
        })
    }

    private fun wifiNetwork(): Network? = connectivity.activeNetwork?.takeIf {
        val caps = connectivity.getNetworkCapabilities(it)
        caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun refresh() {
        val network = wifiNetwork()
        if (automaticNetwork != null && automaticNetwork != network) automaticConnection?.disconnect()
        _wifi.value = network
    }

    fun stopAutomatic() { automaticConnection?.disconnect() }

    suspend fun obtain(
        info: UpdateInfo,
        automatic: Boolean,
        connectionFactory: (String, Network?) -> HttpURLConnection = ::open,
    ): File = transfer.withLock {
        withContext(Dispatchers.IO) {
            val file = installer.apkFile
            _status.value = UpdateDownloadStatus(info.versionCode)
            if (file.isFile && runCatching { installer.validate(info, file) }.isSuccess) {
                _status.value = UpdateDownloadStatus(info.versionCode, ready = true)
                return@withContext file
            }
            val network = if (automatic) wifiNetwork() ?: throw IOException("wifi_required") else null
            fun requireWifi() {
                if (automatic && (!automaticEnabled || wifiNetwork() != network)) throw IOException("wifi_required")
            }
            requireWifi()
            file.parentFile!!.mkdirs()
            val partial = File(file.parentFile, "update.apk.part")

            if (customBackend != null && customBackend.handles(info)) {
                partial.delete()
                try {
                    requireWifi()
                    customBackend.downloadTo(info, partial, automatic) { rawProgress ->
                        requireWifi()
                        val progress = rawProgress.coerceIn(0f, 1f)
                        _status.value = UpdateDownloadStatus(info.versionCode, progress)
                        installer.downloadProgress(info, progress)
                    }
                    installer.validate(info, partial)
                    Files.move(partial.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                    _status.value = UpdateDownloadStatus(info.versionCode, ready = true)
                    return@withContext file
                } finally {
                    partial.delete()
                    if (!_status.value.ready) _status.value = UpdateDownloadStatus(info.versionCode)
                }
            }

            val candidates = orderCandidates(
                (listOf(info.apkUrl) + info.fallbackApkUrls).distinct(),
                network,
                connectionFactory,
                ::requireWifi,
            )

            var lastError: Exception? = null
            for (candidateUrl in candidates) {
                requireWifi()
                partial.delete()
                val connection = connectionFactory(candidateUrl, network)
                if (automatic) { automaticNetwork = network; automaticConnection = connection }
                try {
                    requireWifi()
                    if (connection.responseCode !in 200..299) throw IOException("http_${connection.responseCode}")
                    connection.inputStream.use { input ->
                        partial.outputStream().use { output ->
                            val buffer = ByteArray(64 * 1024)
                            var done = 0L
                            while (true) {
                                currentCoroutineContext().ensureActive()
                                requireWifi()
                                val count = input.read(buffer)
                                if (count < 0) break
                                done += count
                                if (info.sizeBytes <= 0 || done > info.sizeBytes) throw UpdateFailure("size_mismatch")
                                output.write(buffer, 0, count)
                                val progress = (done.toFloat() / info.sizeBytes).coerceIn(0f, 1f)
                                _status.value = UpdateDownloadStatus(info.versionCode, progress)
                                installer.downloadProgress(info, progress)
                            }
                        }
                    }
                    installer.validate(info, partial)
                    Files.move(partial.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                    rememberPreferredHost(candidateUrl)
                    _status.value = UpdateDownloadStatus(info.versionCode, ready = true)
                    return@withContext file
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    if (e.message == "wifi_required") throw e
                    lastError = e
                } finally {
                    connection.disconnect()
                    if (automatic) { automaticConnection = null; automaticNetwork = null }
                    partial.delete()
                    if (!_status.value.ready) _status.value = UpdateDownloadStatus(info.versionCode)
                }
            }

            throw lastError ?: IOException("download_failed")
        }
    }

    private suspend fun orderCandidates(
        urls: List<String>,
        network: Network?,
        connectionFactory: (String, Network?) -> HttpURLConnection,
        requireWifi: () -> Unit,
    ): List<String> {
        if (urls.size <= 1) return urls
        val now = System.currentTimeMillis()
        val cached = preferredHost?.takeIf { now < preferredExpiresAtMs }
        if (cached != null && urls.any { hostOf(it) == cached }) {
            return urls.sortedBy { if (hostOf(it) == cached) 0 else 1 }
        }
        requireWifi()
        val results = coroutineScope {
            urls.map { url -> async(Dispatchers.IO) { url to probeSpeed(url, network, connectionFactory) } }.awaitAll()
        }
        val best = results.filter { it.second > 0.0 }.maxByOrNull { it.second }?.first ?: return urls
        rememberPreferredHost(best)
        return urls.sortedBy { if (it == best) 0 else 1 }
    }

    private fun probeSpeed(
        url: String,
        network: Network?,
        connectionFactory: (String, Network?) -> HttpURLConnection,
    ): Double {
        val conn = runCatching { connectionFactory(url, network) }.getOrNull() ?: return 0.0
        val start = System.nanoTime()
        return try {
            conn.connectTimeout = PROBE_TIMEOUT_MS
            conn.readTimeout = PROBE_TIMEOUT_MS
            if (conn.responseCode !in 200..299) return 0.0
            var total = 0L
            val buf = ByteArray(32 * 1024)
            val deadline = start + PROBE_TIMEOUT_MS * 1_000_000L
            conn.inputStream.use { input ->
                while (total < PROBE_BYTES && System.nanoTime() < deadline) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                }
            }
            if (total < PROBE_MIN_BYTES) 0.0
            else total / ((System.nanoTime() - start).coerceAtLeast(1_000_000L) / 1e9)
        } catch (_: Exception) {
            0.0
        } finally {
            conn.disconnect()
        }
    }

    private fun rememberPreferredHost(url: String) {
        val host = hostOf(url) ?: return
        preferredHost = host
        preferredExpiresAtMs = System.currentTimeMillis() + PREFERRED_TTL_MS
    }

    private fun hostOf(url: String): String? = runCatching { URL(url).host.lowercase() }.getOrNull()

    private fun open(url: String, network: Network?): HttpURLConnection =
        ((network?.openConnection(URL(url)) ?: URL(url).openConnection()) as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 15_000
            setRequestProperty("User-Agent", userAgent)
        }

    private companion object {
        const val PROBE_TIMEOUT_MS = 3_000
        const val PROBE_BYTES = 512 * 1024L
        const val PROBE_MIN_BYTES = 32 * 1024L
        const val PREFERRED_TTL_MS = 7L * 24 * 60 * 60 * 1000L
    }
}
