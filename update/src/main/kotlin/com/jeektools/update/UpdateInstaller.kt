package com.jeektools.update

import android.Manifest
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.AtomicFile
import android.util.Log
import androidx.core.content.IntentCompat
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.UUID

/**
 * PackageInstaller state machine with durable journal recovery, archive signature/digest validation,
 * authenticated capability callbacks, and privacy-safe diagnostics.
 */
class UpdateInstaller(
    private val context: Context,
    private val receiverClass: Class<out BroadcastReceiver>? = null,
    val statusAction: String = "${context.packageName}.UPDATE_STATUS",
    private val callbackScheme: String = "jeektools-update",
    private val failureMessageProvider: ((String) -> String)? = null,
) {
    private val pm get() = context.packageManager
    private val installer get() = pm.packageInstaller
    private val journal = AtomicFile(File(context.noBackupFilesDir, "update-install.json"))
    private var record = runCatching { JSONObject(journal.openRead().bufferedReader().use { it.readText() }) }
        .getOrElse { JSONObject() }
    val state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    private var confirmation: Intent? = null
    val apkFile get() = File(context.cacheDir, "updates/update.apk")

    init { reconcile(recoverInterrupted = true) }

    fun canInstall(): Boolean = pm.canRequestPackageInstalls()

    fun permissionIntent(): Intent = Intent(
        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
        Uri.parse("package:${context.packageName}"),
    )

    @Synchronized
    fun offer(info: UpdateInfo): Boolean {
        if (alreadyInstalled(info)) return false
        saveInfo(info)
        record.remove("error")
        record.remove("status")
        record.remove("reason")
        record.remove("capability")
        record.put("sessionId", -1)
        event("available")
        state.value = UpdateState.Available(info)
        return true
    }

    @Synchronized
    fun pendingDownload(): UpdateInfo? = readInfo()?.takeIf {
        record.optString("stage") in setOf("available", "dismissed") && installedVersion() < it.versionCode
    }

    @Synchronized
    fun downloadProgress(info: UpdateInfo, progress: Float) {
        if ((state.value as? UpdateState.Downloading)?.info == info) state.value = UpdateState.Downloading(info, progress)
    }

    @Synchronized
    fun downloading(info: UpdateInfo): Boolean {
        if (alreadyInstalled(info)) return false
        saveInfo(info)
        record.remove("error")
        record.remove("reason")
        record.remove("status")
        record.put("confirmationSeen", false)
        record.put("sessionId", -1)
        record.remove("capability")
        record.remove("requireUserAction")
        event("downloading")
        state.value = UpdateState.Downloading(info, 0f)
        return true
    }

    /**
     * Validate the actual APK archive (size, SHA-256, package name, strictly newer versionCode,
     * and identical signing certificates).
     */
    fun validate(info: UpdateInfo, apk: File) {
        if (info.sizeBytes <= 0 || apk.length() != info.sizeBytes) throw UpdateFailure("size_mismatch")
        if (info.sha256 != null && !sha256(apk).equals(info.sha256, true)) throw UpdateFailure("digest_mismatch")
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        @Suppress("DEPRECATION")
        val archive = pm.getPackageArchiveInfo(apk.absolutePath, flags)
            ?: throw UpdateFailure("invalid_apk")
        @Suppress("DEPRECATION")
        val installed = pm.getPackageInfo(context.packageName, flags)
        if (archive.packageName != context.packageName) throw UpdateFailure("package_mismatch")
        val archiveVersion = versionCodeOf(archive)
        val installedVersion = versionCodeOf(installed)
        if (archiveVersion != info.versionCode.toLong() || archiveVersion <= installedVersion) {
            throw UpdateFailure("version_mismatch")
        }
        val incoming = signaturesOf(archive)
        val current = signaturesOf(installed)
        if (incoming.isNullOrEmpty() || incoming != current) throw UpdateFailure("signature_mismatch")
    }

    @Synchronized
    fun install(info: UpdateInfo, apk: File = apkFile) {
        if (alreadyInstalled(info)) return
        validate(info, apk)
        saveInfo(info)
        record.remove("error")
        if (!canInstall()) {
            event("permission_required")
            state.value = UpdateState.PermissionRequired(info)
            return
        }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(apk.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
            if (Build.VERSION.SDK_INT >= 33) setPackageSource(PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE)
        }
        val id = installer.createSession(params)
        val capability = UUID.randomUUID().toString()
        record.put("sessionId", id).put("capability", capability)
            .put(
                "requireUserAction",
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED
                } else {
                    JSONObject.NULL
                },
            )
            .put("confirmationSeen", false).remove("status")
        record.remove("reason")
        event("writing")
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, apk.length()).use { output ->
                    apk.inputStream().use { it.copyTo(output) }
                    session.fsync(output)
                }
                val intent = (if (receiverClass != null) Intent(context, receiverClass) else Intent().setPackage(context.packageName))
                    .setAction(statusAction)
                    .setData(callbackUri(id, capability))
                val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                val pending = PendingIntent.getBroadcast(
                    context,
                    id,
                    intent,
                    pendingFlags,
                )
                event("submitted")
                state.value = UpdateState.Installing(info)
                session.commit(pending.intentSender)
            }
        } catch (_: Exception) {
            try { installer.abandonSession(id) } catch (_: Exception) {}
            fail(info, "session_error")
            throw UpdateFailure("session_error")
        }
    }

    @Synchronized
    fun result(intent: Intent) {
        val id = record.optInt("sessionId", -1)
        val capability = record.optString("capability")
        val stage = record.optString("stage")
        val expectsResult = stage in setOf("submitted", "confirmation_required") ||
            (stage == "failed" && record.optString("error") == "session_lost")
        if (id < 0 || capability.isEmpty() || intent.action != statusAction ||
            intent.data != callbackUri(id, capability) ||
            intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1) != id ||
            !expectsResult) return
        val info = readInfo() ?: return
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        record.put("status", status)
        val reason = Regex("\\bINSTALL_(?:FAILED|PARSE_FAILED)_[A-Z0-9_]+\\b")
            .find(intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty())?.value
        if (reason != null) record.put("reason", reason)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                record.put("confirmationSeen", true)
                confirmation = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                if (confirmation == null) { fail(info, "missing_confirmation"); return }
                event("confirmation_required")
                state.value = UpdateState.ConfirmationRequired(info)
            }
            PackageInstaller.STATUS_SUCCESS -> {
                if (installedVersion() >= info.versionCode) complete() else fail(info, "success_unverified")
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> fail(info, "cancelled")
            else -> fail(info, "install_status_$status")
        }
    }

    /** Runs at launch/resume and after MY_PACKAGE_REPLACED. */
    @Synchronized
    fun reconcile(recoverInterrupted: Boolean = false) {
        val info = readInfo() ?: return
        val stage = record.optString("stage")
        if (stage == "succeeded") return
        if (alreadyInstalled(info)) return
        if (stage == "dismissed") return
        when (stage) {
            "available" -> state.value = UpdateState.Available(info)
            "permission_required" -> state.value = UpdateState.PermissionRequired(info)
            "failed" -> state.value = UpdateState.Failed(info, failureMessage(record.optString("error")))
            "submitted", "confirmation_required" -> {
                val session = installer.getSessionInfo(record.optInt("sessionId", -1))
                if (session == null) fail(info, "session_lost")
                else if (stage == "confirmation_required") state.value = UpdateState.ConfirmationRequired(info)
                else state.value = UpdateState.Installing(info)
            }
            "downloading", "writing" -> {
                if (recoverInterrupted) {
                    abandon()
                    fail(info, "interrupted")
                }
            }
        }
    }

    @Synchronized
    fun takeConfirmation(): Intent? = confirmation.also { confirmation = null }

    @Synchronized
    fun cancel() {
        val info = readInfo() ?: return
        abandon()
        fail(info, "cancelled")
    }

    @Synchronized
    fun dismiss() {
        if (state.value is UpdateState.Available) event("dismissed")
        if (state.value is UpdateState.PermissionRequired) event("dismissed")
        if (state.value is UpdateState.Failed) event("dismissed")
        state.value = UpdateState.Idle
    }

    @Synchronized
    fun fail(info: UpdateInfo, code: String) {
        if (alreadyInstalled(info)) return
        abandon()
        saveInfo(info)
        record.put("error", code)
        event("failed")
        state.value = UpdateState.Failed(info, failureMessage(code))
    }

    fun callbackUri(id: Int, capability: String): Uri = Uri.parse("$callbackScheme://result/$id/$capability")

    private fun failureMessage(code: String): String {
        failureMessageProvider?.let { return it(code) }
        val resId = when (code) {
            "cancelled" -> R.string.jeektools_update_cancelled
            "signature_mismatch" -> R.string.jeektools_update_signature_mismatch
            "package_mismatch", "version_mismatch", "invalid_apk", "size_mismatch", "digest_mismatch" -> R.string.jeektools_update_invalid_package
            "interrupted", "session_lost" -> R.string.jeektools_update_interrupted
            else -> R.string.jeektools_update_install_error
        }
        return context.getString(resId) + " ($code)"
    }

    @Synchronized
    fun diagnostics(): JSONObject {
        val source = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { pm.getInstallSourceInfo(context.packageName) }.getOrNull()
        } else {
            null
        }
        val withoutUserAction = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            context.checkSelfPermission(Manifest.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION) == PackageManager.PERMISSION_GRANTED
        return JSONObject().put("schema", 1).put("android", Build.VERSION.RELEASE)
            .put("api", Build.VERSION.SDK_INT).put("targetSdk", context.applicationInfo.targetSdkVersion)
            .put("package", context.packageName).put("installedVersion", installedVersion())
            .put("canRequestPackageInstalls", canInstall())
            .put("withoutUserActionPermission", withoutUserAction)
            .put("installer", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) source?.installingPackageName ?: JSONObject.NULL else JSONObject.NULL)
            .put("initiatingPackage", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) source?.initiatingPackageName ?: JSONObject.NULL else JSONObject.NULL)
            .put("originatingPackage", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) source?.originatingPackageName ?: JSONObject.NULL else JSONObject.NULL)
            .put("updateOwner", if (Build.VERSION.SDK_INT >= 34) source?.updateOwnerPackageName ?: JSONObject.NULL else JSONObject.NULL)
            .put("packageSource", if (Build.VERSION.SDK_INT >= 33) source?.packageSource ?: JSONObject.NULL else JSONObject.NULL)
            .put("selfUpdate", true)
            .put("stage", record.optString("stage", "idle"))
            .put("sessionId", record.optInt("sessionId", -1))
            .put("requestedRequireUserAction", record.opt("requireUserAction") ?: JSONObject.NULL)
            .put("targetVersion", readInfo()?.versionCode ?: JSONObject.NULL)
            .put("confirmationSeen", record.optBoolean("confirmationSeen"))
            .put("status", record.opt("status") ?: JSONObject.NULL)
            .put("error", record.opt("error") ?: JSONObject.NULL)
            .put("platformReason", record.opt("reason") ?: JSONObject.NULL)
            .put("events", record.optJSONArray("events") ?: JSONArray())
    }

    private fun saveInfo(info: UpdateInfo) {
        val fallbacks = JSONArray().apply { info.fallbackApkUrls.forEach(::put) }
        record.put(
            "info",
            JSONObject()
                .put("versionCode", info.versionCode)
                .put("versionName", info.versionName)
                .put("notes", info.notes)
                .put("apkUrl", info.apkUrl)
                .put("sizeBytes", info.sizeBytes)
                .put("sha256", info.sha256)
                .put("fallbackApkUrls", fallbacks),
        )
    }

    private fun readInfo(): UpdateInfo? = runCatching {
        record.optJSONObject("info")?.let {
            val fallbacks = it.optJSONArray("fallbackApkUrls")?.let { arr ->
                (0 until arr.length()).mapNotNull { idx -> arr.optString(idx).takeIf(String::isNotBlank) }
            } ?: emptyList()
            UpdateInfo(
                versionCode = it.getInt("versionCode"),
                versionName = it.getString("versionName"),
                notes = it.getString("notes"),
                apkUrl = it.getString("apkUrl"),
                sizeBytes = it.getLong("sizeBytes"),
                sha256 = it.optString("sha256").takeIf(String::isNotBlank),
                fallbackApkUrls = fallbacks,
            )
        }
    }.getOrNull()

    private fun installedVersion(): Long {
        @Suppress("DEPRECATION")
        return versionCodeOf(pm.getPackageInfo(context.packageName, 0))
    }

    private fun versionCodeOf(info: android.content.pm.PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode
        else @Suppress("DEPRECATION") info.versionCode.toLong()

    private fun signaturesOf(info: android.content.pm.PackageInfo): Set<String>? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners?.map { it.toCharsString() }?.toSet()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.map { it.toCharsString() }?.toSet()
        }

    private fun alreadyInstalled(info: UpdateInfo): Boolean {
        val installed = installedVersion()
        if (info.versionCode <= 0 || installed < info.versionCode) return false
        if ((readInfo()?.versionCode ?: 0) > installed) return true
        val unchanged = readInfo() == info && record.optString("stage") == "succeeded"
        if (!unchanged || record.has("error")) {
            abandon()
            saveInfo(info)
            complete()
        }
        return true
    }

    private fun complete() {
        record.remove("error")
        event("succeeded")
        record.remove("capability")
        persist()
        state.value = UpdateState.Idle
        apkFile.delete()
    }

    private fun abandon() {
        record.optInt("sessionId", -1).takeIf { it >= 0 }?.let { try { installer.abandonSession(it) } catch (_: Exception) {} }
        confirmation = null
    }

    private fun event(stage: String) {
        record.put("stage", stage)
        val prior = record.optJSONArray("events") ?: JSONArray()
        val events = JSONArray()
        for (i in maxOf(0, prior.length() - 23) until prior.length()) events.put(prior.get(i))
        events.put(
            JSONObject().put("stage", stage).put("at", System.currentTimeMillis())
                .put("sessionId", record.optInt("sessionId", -1)).put("status", record.opt("status") ?: JSONObject.NULL)
                .put("error", record.opt("error") ?: JSONObject.NULL)
                .put("targetVersion", readInfo()?.versionCode ?: JSONObject.NULL)
                .put("installedVersion", runCatching { installedVersion() }.getOrNull() ?: JSONObject.NULL)
                .put("canRequestPackageInstalls", canInstall()),
        )
        record.put("events", events)
        persist()
        Log.i("JeekUpdate", "stage=$stage session=${record.optInt("sessionId", -1)} status=${record.opt("status")}")
    }

    private fun persist() {
        val output = journal.startWrite()
        try {
            output.write(record.toString().toByteArray(Charsets.UTF_8))
            journal.finishWrite(output)
        } catch (error: Exception) {
            journal.failWrite(output)
            throw error
        }
    }

    companion object {
        fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
