package com.jeektools.update

import kotlinx.coroutines.flow.Flow
import java.io.File

/** A fixed-URL release download mirror (CNB or GitHub). */
data class ReleaseSource(
    val name: String,
    val manifestUrl: String,
    val apkUrl: String,
)

object UpdateSources {
    const val CNB_NAME = "CNB"
    const val GITHUB_NAME = "GitHub"

    /**
     * Builds the fixed-URL CNB + GitHub release source pair for an Android app channel.
     * Matches `JeekTools.Update.UpdateSources.ForGitHubAndCnb` on .NET.
     */
    fun forGitHubAndCnb(
        githubRepo: String,
        cnbRepo: String,
        releaseTag: String = "latest",
        manifestFileName: String = "android-latest.json",
        apkFileName: String,
    ): List<ReleaseSource> {
        val gh = githubRepo.trim('/')
        val cnb = cnbRepo.trim('/')
        return listOf(
            ReleaseSource(
                name = CNB_NAME,
                manifestUrl = "https://cnb.cool/$cnb/-/releases/download/$releaseTag/$manifestFileName",
                apkUrl = "https://cnb.cool/$cnb/-/releases/download/$releaseTag/$apkFileName",
            ),
            ReleaseSource(
                name = GITHUB_NAME,
                manifestUrl = "https://github.com/$gh/releases/download/$releaseTag/$manifestFileName",
                apkUrl = "https://github.com/$gh/releases/download/$releaseTag/$apkFileName",
            ),
        )
    }
}

/** A release discovered from a fixed CNB or GitHub manifest. */
data class UpdateInfo(
    val versionCode: Int,
    val versionName: String,
    val notes: String,
    val apkUrl: String,
    val sizeBytes: Long,
    /** Lowercase hex SHA-256 from manifest; null skips digest validation. */
    val sha256: String?,
    /** Fallback APK download URLs (e.g. GitHub when CNB fails, or vice versa). */
    val fallbackApkUrls: List<String> = emptyList(),
)

sealed interface UpdateState {
    data object Idle : UpdateState
    data class Available(val info: UpdateInfo) : UpdateState
    data class Downloading(val info: UpdateInfo, val progress: Float) : UpdateState
    data class Installing(val info: UpdateInfo) : UpdateState
    data class PermissionRequired(val info: UpdateInfo) : UpdateState
    data class ConfirmationRequired(val info: UpdateInfo) : UpdateState
    data class Failed(val info: UpdateInfo, val message: String?) : UpdateState
}

enum class CheckResult { UPDATE_AVAILABLE, UP_TO_DATE, FAILED }

data class UpdateDownloadStatus(
    val versionCode: Int = 0,
    val progress: Float? = null,
    val ready: Boolean = false,
)

class UpdateFailure(val code: String) : Exception(code)

/** Minimal persisted settings snapshot required by [AppUpdater]. */
data class UpdatePreferencesSnapshot(
    val autoUpdateCheck: Boolean,
    val lastUpdateCheck: Long,
    val skippedUpdateVersion: Int,
)

/** Host-provided persistence bridge (DataStore, SharedPreferences, etc.). */
interface UpdatePreferencesStore {
    val autoUpdateEnabled: Flow<Boolean>
    suspend fun current(): UpdatePreferencesSnapshot
    suspend fun setLastUpdateCheck(epochMillis: Long)
    suspend fun setSkippedUpdateVersion(versionCode: Int)
}

/**
 * Optional custom update backend (such as a paired PC server over pinned TLS).
 * When [isActive] returns true, [AppUpdater] exclusively checks and downloads updates
 * through this backend instead of querying public CNB/GitHub mirrors.
 */
interface CustomUpdateBackend {
    /** True when the phone is connected/paired with a PC server and should update only from it. */
    fun isActive(): Boolean

    /** True when [info] should be downloaded via [downloadTo] rather than HTTP mirrors. */
    fun handles(info: UpdateInfo): Boolean = isActive()

    /**
     * Queries the paired PC for its offered Android APK release.
     * Returns null when the PC is reachable but has no APK deployed; throws on network/protocol failure.
     */
    suspend fun fetchLatest(): UpdateInfo?

    /**
     * Downloads the APK for [info] into [destination], reporting progress in 0f..1f.
     * Implementations should check cancellation and invoke [onProgress] periodically.
     */
    suspend fun downloadTo(
        info: UpdateInfo,
        destination: File,
        automatic: Boolean,
        onProgress: (Float) -> Unit,
    )
}

/** Configuration for [AppUpdater] and [UpdateDownload]. */
data class UpdateConfig(
    val sources: List<ReleaseSource>,
    val currentVersionCode: Int,
    val userAgent: String,
    val checkIntervalMs: Long = 24 * 60 * 60 * 1000L,
    val pairedCheckIntervalMs: Long = 10 * 60 * 1000L,
    val retryIntervalMs: Long = 5 * 60 * 1000L,
    val manifestTimeoutMs: Int = 5_000,
    val newerGraceMs: Long = 400L,
)
