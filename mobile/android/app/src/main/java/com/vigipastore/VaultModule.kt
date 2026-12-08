package com.vigipastore

import com.facebook.react.bridge.LifecycleEventListener
import com.facebook.react.bridge.WindowFocusChangeListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.common.LifecycleState
import java.util.concurrent.Executors
import org.json.JSONArray
import org.json.JSONObject
import uniffi.vigipastore_mobile.BackupFailure
import uniffi.vigipastore_mobile.RecordInput
import uniffi.vigipastore_mobile.RecordFailure
import uniffi.vigipastore_mobile.MobileVault
import uniffi.vigipastore_mobile.Outcome

class VaultModule(context: ReactApplicationContext) :
    NativeVaultSpec(context), LifecycleEventListener, WindowFocusChangeListener {
    private val clipboard = VaultClipboard(context)
    private val vault = MobileVault(context.noBackupFilesDir.absolutePath)
    private val worker = Executors.newSingleThreadExecutor()
    private val documents = BackupDocuments(context, worker)
    private val lifecycle = Any()
    private var foreground = false
    private var pending = false
    private var recordRequests = 0
    private var epoch = 0L
    private var restoreInput: BackupDocuments.Import? = null

    init {
        UiThreadUtil.runOnUiThread {
            context.addActivityEventListener(documents)
            context.addLifecycleEventListener(this)
            context.addWindowFocusChangeListener(this)
            onHostResume()
        }
    }

    override fun getName() = NAME

    override fun status(promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                promise.resolve(if (foreground) vault.status().name else "LOCKED")
            }
        }
    }

    override fun create(password: String, confirmation: String, promise: Promise) =
        submit(promise) { vault.create(password, confirmation) }

    override fun unlock(password: String, promise: Promise) =
        submit(promise) { vault.unlock(password) }

    override fun exportBackup(promise: Promise) {
        synchronized(lifecycle) {
            if (!foreground || pending || recordRequests > 0) {
                promise.reject(if (foreground) "BUSY" else "LOCKED", "Vault unavailable.")
                return
            }
            recordRequests++
            val admitted = epoch
            worker.execute {
                val file = documents.temporaryFile()
                val result = runCatching {
                    if (!synchronized(lifecycle) { foreground && admitted == epoch }) {
                        throw BackupFailure.Interrupted()
                    }
                    vault.exportBackup(file.absolutePath)
                }
                UiThreadUtil.runOnUiThread {
                    synchronized(lifecycle) {
                        recordRequests--
                        if (!foreground || admitted != epoch) {
                            file.delete()
                            rejectBackup(promise, BackupFailure.Interrupted())
                        } else if (result.isSuccess) {
                            // Only the already encrypted file crosses the picker pause.
                            documents.save(file, promise)
                        } else {
                            file.delete()
                            rejectBackup(promise, result.exceptionOrNull())
                        }
                    }
                }
            }
        }
    }

    override fun chooseBackup(promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                when {
                    !foreground || pending || recordRequests > 0 ->
                        promise.reject("BUSY", "Vault unavailable.")
                    vault.status() != Outcome.MISSING ->
                        rejectBackup(promise, BackupFailure.AlreadyExists())
                    else -> documents.choose(promise)
                }
            }
        }
    }

    override fun clearBackupSelection() {
        UiThreadUtil.runOnUiThread { documents.clearSource() }
    }

    override fun restoreBackup(password: String, promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                val source = documents.source
                if (!foreground || pending || recordRequests > 0 || source == null) {
                    promise.reject(if (source == null) "NO_SOURCE" else "BUSY", "Restore unavailable.")
                    return@synchronized
                }
                val generation = vault.backupGeneration()
                val input = BackupDocuments.Import()
                restoreInput = input
                val admitted = epoch
                pending = true
                worker.execute {
                    val file = documents.temporaryFile()
                    val result = runCatching {
                        documents.stageImport(source, file, input) {
                            if (!synchronized(lifecycle) { foreground && admitted == epoch }) {
                                throw BackupFailure.Interrupted()
                            }
                        }
                        vault.restoreBackup(file.absolutePath, password, generation)
                    }
                    file.delete()
                    UiThreadUtil.runOnUiThread {
                        synchronized(lifecycle) {
                            pending = false
                            restoreInput = null
                            if (result.isSuccess) {
                                documents.clearSource()
                                promise.resolve("LOCKED")
                            } else {
                                rejectBackup(promise, if (admitted != epoch) BackupFailure.Interrupted()
                                    else result.exceptionOrNull())
                            }
                        }
                    }
                }
            }
        }
    }

    private fun rejectBackup(promise: Promise, failure: Throwable?) {
        val code = when (failure) {
            is BackupFailure.Locked -> "LOCKED"
            is BackupFailure.Busy -> "BUSY"
            is BackupFailure.Interrupted -> "INTERRUPTED"
            is BackupFailure.AlreadyExists -> "ALREADY_EXISTS"
            is BackupFailure.UnlockFailed -> "UNLOCK_FAILED"
            is BackupFailure.InvalidBackup -> "INVALID_BACKUP"
            is BackupFailure.UnsupportedFormat -> "UNSUPPORTED_FORMAT"
            is BackupFailure.LimitExceeded -> "LIMIT_EXCEEDED"
            else -> "UNAVAILABLE"
        }
        promise.reject(code, "Backup operation failed.")
    }

    override fun listRecords(query: String, promise: Promise) = recordRequest(promise) {
        JSONArray().apply {
            vault.listRecords(query).forEach {
                put(JSONObject().put("id", it.id).put("title", it.title).put("login", it.login))
            }
        }.toString()
    }

    override fun readRecord(id: String, promise: Promise) = recordRequest(promise) {
        val record = vault.readRecord(id)
        with(record.fields) {
            JSONObject().put("id", record.id).put("title", title).put("login", login)
                .put("password", password).put("website", website).put("notes", notes)
                .put("tags", JSONArray(tags)).put("createdAt", record.createdAt)
                .put("modifiedAt", record.modifiedAt).toString()
        }
    }

    override fun saveRecord(id: String, fields: String, promise: Promise) = recordRequest(promise) {
        val input = JSONObject(fields)
        val tags = input.getJSONArray("tags")
        vault.saveRecord(id.ifEmpty { null }, RecordInput(
            input.getString("title"), input.getString("login"), input.getString("password"),
            input.getString("website"), input.getString("notes"),
            List(tags.length()) { tags.getString(it) }
        ))
    }

    override fun deleteRecord(id: String, promise: Promise) = recordRequest(promise) {
        vault.deleteRecord(id)
        ""
    }

    override fun copyCredential(id: String, password: Boolean, promise: Promise) =
        recordRequest(promise, publish = {
            clipboard.copy(it, password)
            ""
        }) { vault.credential(id, password) }

    private fun recordRequest(
        promise: Promise,
        publish: (String) -> String = { it },
        action: () -> String
    ) {
        synchronized(lifecycle) {
            if (!foreground || pending || recordRequests >= 8) {
                promise.reject(if (foreground) "BUSY" else "LOCKED", "Vault unavailable.")
                return
            }
            recordRequests++
            val admitted = epoch
            worker.execute {
                val result = runCatching {
                    if (!synchronized(lifecycle) { foreground && admitted == epoch }) {
                        throw RecordFailure.Interrupted()
                    }
                    action()
                }
                UiThreadUtil.runOnUiThread {
                    synchronized(lifecycle) {
                        recordRequests--
                        if (!foreground || admitted != epoch) {
                            promise.reject("INTERRUPTED", "Vault session ended.")
                        } else {
                            result.fold(
                                onSuccess = {
                                    try {
                                        promise.resolve(publish(it))
                                    } catch (_: Exception) {
                                        promise.reject("CLIPBOARD_UNAVAILABLE", "Clipboard unavailable.")
                                    }
                                },
                                onFailure = {
                                    val code = when (it) {
                                        is RecordFailure.Locked -> "LOCKED"
                                        is RecordFailure.NotFound -> "NOT_FOUND"
                                        is RecordFailure.InvalidInput, is org.json.JSONException -> "INVALID_INPUT"
                                        is RecordFailure.LimitExceeded -> "LIMIT_EXCEEDED"
                                        is RecordFailure.Busy -> "BUSY"
                                        is RecordFailure.Interrupted -> "INTERRUPTED"
                                        else -> "UNAVAILABLE"
                                    }
                                    promise.reject(code, "Record operation failed.")
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    // Admission and native publication are separate. If a lifecycle change
    // races the native call, the worker discards the session before replying.
    private fun submit(promise: Promise, action: () -> Outcome) {
        synchronized(lifecycle) {
            if (!foreground || pending || recordRequests > 0) {
                promise.resolve(if (foreground) "BUSY" else "INTERRUPTED")
                return
            }
            pending = true
            val admitted = epoch
            worker.execute {
                val result = try {
                    val active = synchronized(lifecycle) { foreground && admitted == epoch }
                    if (active) action() else Outcome.INTERRUPTED
                } catch (_: Exception) {
                    vault.lock()
                    Outcome.UNAVAILABLE
                }
                synchronized(lifecycle) {
                    pending = false
                    if (!foreground || admitted != epoch) {
                        vault.lock()
                        promise.resolve("INTERRUPTED")
                    } else {
                        promise.resolve(result.name)
                    }
                }
            }
        }
    }

    override fun lock(promise: Promise) {
        synchronized(lifecycle) {
            epoch++
            vault.lock()
            UiThreadUtil.runOnUiThread { clipboard.clear() }
            promise.resolve(vault.status().name)
        }
    }

    override fun onHostResume() {
        synchronized(lifecycle) {
            foreground = reactApplicationContext.lifecycleState == LifecycleState.RESUMED
        }
    }

    override fun onHostPause() {
        val input = synchronized(lifecycle) {
            foreground = false
            epoch++
            vault.lock()
            UiThreadUtil.runOnUiThread { clipboard.clear() }
            restoreInput
        }
        input?.cancel()
    }

    override fun onWindowFocusChange(hasFocus: Boolean) {
        if (hasFocus) clipboard.onWindowFocus()
    }

    override fun onHostDestroy() = onHostPause()

    override fun invalidate() {
        onHostPause()
        UiThreadUtil.runOnUiThread {
            reactApplicationContext.removeActivityEventListener(documents)
            documents.dispose()
        }
        reactApplicationContext.removeLifecycleEventListener(this)
        reactApplicationContext.removeWindowFocusChangeListener(this)
        worker.shutdown()
        super.invalidate()
    }

    companion object {
        const val NAME = "NativeVault"
    }
}
