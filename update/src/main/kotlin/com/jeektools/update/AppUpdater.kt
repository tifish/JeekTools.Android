package com.jeektools.update

import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

/**
 * Coordinates automatic & manual update checks against fixed CNB/GitHub manifests,
 * Wi-Fi APK prefetching, and PackageInstaller self-updates.
 */
class AppUpdater(
    private val config: UpdateConfig,
    private val preferences: UpdatePreferencesStore,
    val installer: UpdateInstaller,
    val downloads: UpdateDownload,
    private val customBackend: CustomUpdateBackend? = null,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val state: StateFlow<UpdateState> = installer.state.asStateFlow()

    private val checking = Mutex()
    private var lastAutomaticAttempt = 0L
    private var delayedCheck: Job? = null
    private var prefetch: Job? = null

    init {
        scope.launch { downloads.wifi.collect { if (it != null) scheduleCheck() } }
        scope.launch {
            preferences.autoUpdateEnabled.distinctUntilChanged().collect { enabled ->
                downloads.automaticEnabled = enabled
                if (enabled) scheduleCheck()
            }
        }
    }

    @Synchronized
    private fun scheduleCheck() {
        if (delayedCheck?.isActive == true) return
        delayedCheck = scope.launch { delay(5_000); checkIfDue() }
    }

    val isUsingPairedBackend: Boolean
        get() = customBackend?.isActive() == true

    /** Startup, foreground and Wi-Fi return share the check interval and short failure backoff. */
    suspend fun checkIfDue() = checking.withLock {
        installer.reconcile()
        val current = preferences.current()
        downloads.automaticEnabled = current.autoUpdateCheck
        installer.pendingDownload()?.takeIf { it.versionCode != current.skippedUpdateVersion }?.let { prepareDownload(it) }
        if (!current.autoUpdateCheck) return@withLock
        if (state.value != UpdateState.Idle) return@withLock
        val now = System.currentTimeMillis()
        val interval = if (isUsingPairedBackend) config.pairedCheckIntervalMs else config.checkIntervalMs
        if (now - current.lastUpdateCheck in 0 until interval ||
            now - lastAutomaticAttempt in 0 until config.retryIntervalMs) return@withLock
        lastAutomaticAttempt = now
        val info = when (val outcome = fetchLatestOutcome()) {
            is FetchOutcome.Found -> outcome.info
            FetchOutcome.None -> {
                preferences.setLastUpdateCheck(System.currentTimeMillis())
                return@withLock
            }
            FetchOutcome.Failed -> return@withLock
        }
        preferences.setLastUpdateCheck(System.currentTimeMillis())
        if (state.value == UpdateState.Idle && info.versionCode > config.currentVersionCode && info.versionCode != current.skippedUpdateVersion) {
            if (installer.offer(info)) prepareDownload(info)
        }
    }

    /** Manual check from Settings: ignores check interval and skipped version. */
    suspend fun checkNow(): CheckResult = checking.withLock {
        val info = when (val outcome = fetchLatestOutcome()) {
            is FetchOutcome.Found -> outcome.info
            FetchOutcome.None -> {
                preferences.setLastUpdateCheck(System.currentTimeMillis())
                return@withLock CheckResult.UP_TO_DATE
            }
            FetchOutcome.Failed -> return@withLock CheckResult.FAILED
        }
        preferences.setLastUpdateCheck(System.currentTimeMillis())
        if (info.versionCode <= config.currentVersionCode) return@withLock CheckResult.UP_TO_DATE
        if (state.value is UpdateState.Installing || state.value is UpdateState.Downloading ||
            state.value is UpdateState.ConfirmationRequired || state.value is UpdateState.PermissionRequired) return@withLock CheckResult.UPDATE_AVAILABLE
        if (!installer.offer(info)) return@withLock CheckResult.UP_TO_DATE
        downloads.automaticEnabled = preferences.current().autoUpdateCheck
        prepareDownload(info)
        CheckResult.UPDATE_AVAILABLE
    }

    private sealed interface FetchOutcome {
        data class Found(val info: UpdateInfo) : FetchOutcome
        data object None : FetchOutcome
        data object Failed : FetchOutcome
    }

    private suspend fun fetchLatestOutcome(): FetchOutcome = try {
        val backend = customBackend
        if (backend != null && backend.isActive()) {
            val paired = backend.fetchLatest()
            if (paired != null) FetchOutcome.Found(paired) else FetchOutcome.None
        } else {
            val online = ManifestClient.fetchLatest(
                sources = config.sources,
                userAgent = config.userAgent,
                timeoutMs = config.manifestTimeoutMs,
                graceMs = config.newerGraceMs,
            )
            if (online != null) FetchOutcome.Found(online) else FetchOutcome.Failed
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (error: Exception) {
        Log.i(TAG, "update check failed: ${error.javaClass.simpleName}")
        FetchOutcome.Failed
    }

    @Synchronized
    private fun prepareDownload(info: UpdateInfo) {
        if (prefetch?.isActive == true) return
        prefetch = scope.launch {
            try { downloads.obtain(info, automatic = true) }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (error: Exception) { Log.i(TAG, "update preparation paused: ${error.javaClass.simpleName}") }
        }
    }

    fun dismiss(skip: Boolean) {
        val info = (state.value as? UpdateState.Available)?.info ?: (state.value as? UpdateState.Failed)?.info
        installer.dismiss()
        if (skip && info != null) {
            prefetch?.cancel()
            downloads.stopAutomatic()
            scope.launch { preferences.setSkippedUpdateVersion(info.versionCode) }
        }
    }

    @Synchronized
    fun downloadAndInstall(info: UpdateInfo) {
        if (state.value is UpdateState.Downloading || state.value is UpdateState.Installing || state.value is UpdateState.ConfirmationRequired) return
        if (!installer.downloading(info)) return
        scope.launch {
            try {
                val apk = downloads.obtain(info, automatic = false)
                installer.install(info, apk)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (e: Exception) {
                installer.fail(info, (e as? UpdateFailure)?.code ?: "download_or_install_error")
            }
        }
    }

    fun onForeground() {
        scope.launch {
            installer.reconcile()
            val pending = state.value as? UpdateState.PermissionRequired
            if (pending != null && installer.canInstall()) downloadAndInstall(pending.info)
            scheduleCheck()
        }
    }

    fun retryConfirmation() {
        val pending = state.value as? UpdateState.ConfirmationRequired ?: return
        installer.cancel()
        downloadAndInstall(pending.info)
    }

    fun diagnostics(): JSONObject = installer.diagnostics()
        .put("sourceMode", if (isUsingPairedBackend) "paired_pc" else "online")
        .put(
            "download",
            JSONObject()
                .put("wifiConnected", downloads.wifi.value != null)
                .put("automaticEnabled", downloads.automaticEnabled)
                .put("versionCode", downloads.status.value.versionCode)
                .put("ready", downloads.status.value.ready)
                .put("progress", downloads.status.value.progress ?: JSONObject.NULL),
        )

    private companion object {
        const val TAG = "AppUpdater"
    }
}
