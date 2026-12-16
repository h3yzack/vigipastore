package com.vigipastore

import android.os.Build
import android.content.Context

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
import uniffi.vigipastore_mobile.MobilePairing
import uniffi.vigipastore_mobile.PairingStage
import uniffi.vigipastore_mobile.MobileVault
import uniffi.vigipastore_mobile.Outcome

class VaultModule(context: ReactApplicationContext) :
    NativeVaultSpec(context), LifecycleEventListener, WindowFocusChangeListener {
    private val clipboard = VaultClipboard(context)
    private val vaultDirectory = context.noBackupFilesDir.absolutePath
    private val vault = MobileVault(vaultDirectory)
    private val pairing = MobilePairing()
    private val pairingStorage = PairingStorage(context, pairing::isDisconnected)
    private val notices = context.getSharedPreferences("pairing-notices", Context.MODE_PRIVATE)
    private val checkpointStorage = CheckpointStorage(context)
    private val pairingWorker = Executors.newSingleThreadExecutor()
    private var pairingBusy = false
    private var syncing = false
    private var deferredScan: Pair<String, Promise>? = null
    private val scanner = PairingScan { qr, promise ->
        synchronized(lifecycle) {
            if (foreground) startPairingScan(qr, promise) else deferredScan = qr to promise
        }
    }
    private val worker = Executors.newSingleThreadExecutor()
    private val documents = BackupDocuments(context, worker)
    private val lifecycle = Any()
    private var foreground = false
    private var pending = false
    private var recordRequests = 0
    private var epoch = 0L
    private var restoreInput: BackupDocuments.Import? = null

    init {
        pairingWorker.execute { pairing.cleanInterruptedFirstTransfer(vaultDirectory) }
        UiThreadUtil.runOnUiThread {
            context.addActivityEventListener(documents)
            context.addActivityEventListener(scanner)
            context.addLifecycleEventListener(this)
            context.addWindowFocusChangeListener(this)
            onHostResume()
        }
    }

    override fun getName() = NAME

    override fun status(promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                val current = vault.status()
                promise.resolve(when {
                    !foreground -> "LOCKED"
                    current == Outcome.UNLOCKED_DISCONNECTED ||
                        current == Outcome.UNLOCKED_REMOVAL_PENDING -> current.name
                    vault.isReadOnly() -> "UNLOCKED_READ_ONLY"
                    else -> current.name
                })
            }
        }
    }

    override fun create(password: String, confirmation: String, promise: Promise) =
        submit(promise) { vault.create(password, confirmation) }

    override fun unlock(password: String, promise: Promise) =
        submit(promise) {
            // Keep vault authentication available even when the pairing key is unavailable.
            val bytes = runCatching { pairingStorage.read() }.getOrNull()
            try { vault.unlock(password, bytes, checkpointStorage) } finally { bytes?.fill(0) }
        }

    private fun startPairingScan(qr: String, promise: Promise) = pairingTask(promise) { generation ->
        withPairingState { bytes ->
            pairing.pair(generation, qr, Build.MODEL.orEmpty(), bytes, pairingStorage).name
        }
    }

    override fun scanPairingInvitation(promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                val activity = reactApplicationContext.getCurrentActivity()
                if (!canPair() || pairingBusy || activity == null) {
                    promise.reject("PAIRING_UNAVAILABLE", "Pairing is unavailable.")
                } else {
                    scanner.launch(activity, promise)
                }
            }
        }
    }

    override fun pairingStatus(promise: Promise) {
        synchronized(lifecycle) {
            if (!canPair()) {
                promise.reject("PAIRING_UNAVAILABLE", "Pairing is unavailable.")
                return
            }
            worker.execute {
                try {
                    val running = pairing.stage(null)
                    val stage = if (running == PairingStage.RemovalPending || pairingStorage.hasPendingRemoval()) {
                        val saved = runCatching {
                            withPairingState { bytes -> bytes != null && pairing.isDisconnected(bytes) }
                        }.getOrDefault(false)
                        if (saved) PairingStage.Disconnected else PairingStage.RemovalPending
                    } else if (running == PairingStage.Idle || running == PairingStage.Failed) {
                        withPairingState { bytes ->
                            if (bytes == null) running else pairing.stage(bytes)
                        }
                    } else running
                    val status = when (stage) {
                        PairingStage.Idle -> "idle"
                        PairingStage.Connecting -> "connecting"
                        is PairingStage.Confirm -> "confirm"
                        PairingStage.AwaitingMac -> "waiting"
                        PairingStage.Pending -> "pending"
                        PairingStage.Paired -> "paired"
                        PairingStage.Connected -> "connected"
                        PairingStage.Disconnected -> "disconnected"
                        PairingStage.RemovalPending -> "removalPending"
                        PairingStage.Failed -> "failed"
                        is PairingStage.Downloading -> "downloading"
                        PairingStage.TransferReady -> "transferReady"
                        PairingStage.TransferWaiting -> "transferWaiting"
                        PairingStage.TransferFailed -> "transferFailed"
                    }
                    val response = JSONObject().put("stage", status)
                    if (stage is PairingStage.Confirm) response.put("code", stage.code)
                    if (stage is PairingStage.Downloading) {
                        response.put("received", stage.received.toLong())
                        response.put("total", stage.total.toLong())
                    }
                    promise.resolve(response.toString())
                } catch (_: Exception) {
                    promise.reject("SECURE_STORAGE_UNAVAILABLE", "Pairing state is unavailable.")
                }
            }
        }
    }

    override fun approvePairing(code: String, promise: Promise) {
        synchronized(lifecycle) { promise.resolve(canPair() && pairing.approve(code)) }
    }

    override fun checkPairingConnection(promise: Promise) = pairingTask(promise) { generation ->
        withPairingState { bytes -> bytes != null && pairing.reconnect(generation, bytes, pairingStorage) }
    }

    override fun downloadFirstVault(promise: Promise) = pairingTask(promise) { generation ->
        withPairingState { bytes ->
            checkNotNull(bytes)
            pairing.downloadFirstVault(generation, vaultDirectory, bytes, pairingStorage).name
        }
    }

    override fun installFirstVault(password: String, promise: Promise) = pairingTask(promise) { generation ->
        withPairingState { bytes ->
            checkNotNull(bytes)
            pairing.installFirstVault(generation, vault, bytes, password, pairingStorage, checkpointStorage).name
        }
    }

    override fun cancelFirstTransfer(promise: Promise) {
        synchronized(lifecycle) {
            pairing.cancel()
            epoch++
            vault.lock()
            pairingWorker.execute {
                pairing.discardFirstTransfer(vaultDirectory)
                promise.resolve(true)
            }
        }
    }

    override fun cancelPairing() {
        synchronized(lifecycle) { pairing.cancel() }
    }

    override fun discardPendingPairing(promise: Promise) = pairingTask(promise) {
        pairing.cancel()
        pairingStorage.clearPending(pairing::isVerified)
    }

    private fun canPair() = foreground && !pending && vault.status() == Outcome.MISSING

    private fun <T> withPairingState(action: (ByteArray?) -> T): T {
        val data = pairingStorage.read()
        try { return action(data) } finally { data?.fill(0) }
    }

    private fun pairingTask(promise: Promise, action: (ULong) -> Any) {
        synchronized(lifecycle) {
            if (!canPair() || pairingBusy) {
                promise.reject("PAIRING_UNAVAILABLE", "Pairing is unavailable.")
                return
            }
            pairingBusy = true
            val admitted = epoch
            val generation = pairing.generation()
            pairingWorker.execute {
                val result = runCatching {
                    check(synchronized(lifecycle) { canPair() && admitted == epoch })
                    action(generation)
                }
                synchronized(lifecycle) {
                    pairingBusy = false
                    if (!foreground || admitted != epoch) {
                        promise.resolve(null)
                    } else {
                        result.fold({ promise.resolve(it) }, { promise.reject("PAIRING_UNAVAILABLE", "Pairing is unavailable.") })
                    }
                }
            }
        }
    }

    override fun exportBackup(promise: Promise) {
        synchronized(lifecycle) {
            if (!foreground || pending || pairingBusy || recordRequests > 0) {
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
            is BackupFailure.UnresolvedConflicts -> "UNRESOLVED_CONFLICTS"
            is BackupFailure.LimitExceeded -> "LIMIT_EXCEEDED"
            else -> "UNAVAILABLE"
        }
        promise.reject(code, "Backup operation failed.")
    }

    override fun syncStatus(promise: Promise) = recordRequest(promise) {
        vault.syncStatus()?.let { state ->
            JSONObject().put("pending", state.pending.toLong())
                .put("conflicts", JSONArray(state.conflicts))
                .put("recoveryRequired", state.recoveryRequired)
                .put("lastSuccess", state.lastSuccess?.toLong() ?: JSONObject.NULL).toString()
        } ?: "null"
    }

    override fun syncNow(promise: Promise) {
        synchronized(lifecycle) {
            val current = vault.status()
            if (foreground && current == Outcome.UNLOCKED_DISCONNECTED) {
                promise.resolve("REMOVED")
                return
            }
            if (foreground && current == Outcome.UNLOCKED_REMOVAL_PENDING) {
                promise.resolve("REMOVAL_STORAGE_UNAVAILABLE")
                return
            }
            if (!foreground || pending || pairingBusy || syncing || current != Outcome.UNLOCKED) {
                promise.resolve("BUSY")
                return
            }
            syncing = true
            val admitted = epoch
            val generation = pairing.generation()
            // Socket waits stay off the record queue. Rust rechecks the vault
            // generation for every transaction and pairing.cancel closes the socket.
            pairingWorker.execute {
                val result = runCatching {
                    check(synchronized(lifecycle) { foreground && admitted == epoch })
                    withPairingState { bytes ->
                        pairing.syncNow(generation, vault, checkNotNull(bytes), pairingStorage).name
                    }
                }.getOrDefault("REVIEW")
                synchronized(lifecycle) {
                    syncing = false
                    if (foreground && admitted == epoch) promise.resolve(result)
                    else promise.reject("INTERRUPTED", "Vault session ended.")
                }
            }
        }
    }

    override fun retryRemovalEvidence(promise: Promise) = recordRequest(promise) {
        if (vault.status() == Outcome.UNLOCKED_REMOVAL_PENDING) {
            withPairingState { bytes -> bytes?.let(vault::confirmSavedRemoval) }
        }
        vault.status().name
    }

    override fun removalNotice(promise: Promise) {
        synchronized(lifecycle) {
            promise.resolve(foreground && vault.status() == Outcome.UNLOCKED_DISCONNECTED &&
                !notices.getBoolean("removal-acknowledged", false))
        }
    }

    override fun acknowledgeRemovalNotice(promise: Promise) {
        synchronized(lifecycle) {
            if (!foreground || vault.status() != Outcome.UNLOCKED_DISCONNECTED) {
                promise.resolve(false)
                return
            }
            worker.execute {
                promise.resolve(notices.edit().putBoolean("removal-acknowledged", true).commit())
            }
        }
    }

    override fun syncConflict(id: String, promise: Promise) = recordRequest(promise) {
        JSONArray().apply {
            vault.syncConflict(id).forEach { version ->
                val fields = version.fields?.let {
                    JSONObject().put("title", it.title).put("login", it.login)
                        .put("password", it.password).put("website", it.website)
                        .put("notes", it.notes).put("tags", JSONArray(it.tags))
                        .put("modifiedAt", version.modifiedAt?.toLong())
                }
                put(JSONObject().put("head", version.head).put("fields", fields ?: JSONObject.NULL))
            }
        }.toString()
    }

    override fun resolveConflict(id: String, heads: String, selected: String, promise: Promise) =
        recordRequest(promise) {
            val ids = JSONArray(heads)
            require(ids.length() in 2..64)
            if (vault.resolveConflict(id, List(ids.length()) { ids.getString(it) }, selected)) "OK"
            else "CHANGED"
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
            if (!foreground || pending || pairingBusy || recordRequests > 0) {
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
            pairing.cancel()
            vault.lock()
            UiThreadUtil.runOnUiThread { clipboard.clear() }
            promise.resolve(vault.status().name)
        }
    }

    override fun onHostResume() {
        synchronized(lifecycle) {
            foreground = reactApplicationContext.lifecycleState == LifecycleState.RESUMED
            if (foreground) {
                val scan = deferredScan
                deferredScan = null
                scan?.let { startPairingScan(it.first, it.second) }
            }
        }
    }

    override fun onHostPause() {
        val input = synchronized(lifecycle) {
            foreground = false
            epoch++
            pairing.cancel()
            vault.lock()
            UiThreadUtil.runOnUiThread { clipboard.clear() }
            restoreInput
        }
        input?.cancel()
    }

    override fun onWindowFocusChange(hasFocus: Boolean) {
        if (hasFocus) clipboard.onWindowFocus()
    }

    override fun onHostDestroy() {
        onHostPause()
        synchronized(lifecycle) {
            deferredScan?.second?.resolve("CANCELLED")
            deferredScan = null
        }
        scanner.dispose()
    }

    override fun invalidate() {
        onHostDestroy()
        UiThreadUtil.runOnUiThread {
            reactApplicationContext.removeActivityEventListener(documents)
            reactApplicationContext.removeActivityEventListener(scanner)
            scanner.dispose()
            documents.dispose()
        }
        reactApplicationContext.removeLifecycleEventListener(this)
        reactApplicationContext.removeWindowFocusChangeListener(this)
        worker.shutdown()
        pairingWorker.shutdown()
        super.invalidate()
    }

    companion object {
        const val NAME = "NativeVault"
    }
}
