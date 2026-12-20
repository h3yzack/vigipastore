package com.vigipastore

import android.os.Build
import android.content.Context

import com.facebook.react.bridge.LifecycleEventListener
import com.facebook.react.bridge.WindowFocusChangeListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.common.LifecycleState
import java.io.File
import java.io.IOException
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
import uniffi.vigipastore_mobile.MobileRejoinArchive
import uniffi.vigipastore_mobile.RejoinActivation
import uniffi.vigipastore_mobile.RejoinComparison
import uniffi.vigipastore_mobile.RejoinFailure
import uniffi.vigipastore_mobile.RejoinSelection
import uniffi.vigipastore_mobile.RejoinStatus
import uniffi.vigipastore_mobile.RejoinVersion

class VaultModule(context: ReactApplicationContext) :
    NativeVaultSpec(context), LifecycleEventListener, WindowFocusChangeListener {
    private val clipboard = VaultClipboard(context)
    private val slotContext = context
    private val pairing = MobilePairing()
    private val slotStore = VaultSlots(context)
    private val initialSelection = runCatching(slotStore::load)
    @Volatile private var selection = initialSelection.getOrDefault(VaultSelection())
    @Volatile private var slotBlocked = initialSelection.isFailure
    @Volatile private var activeSlot = VaultSlot(context, pairing, selection.active)
    @Volatile private var rejoinCandidate: VaultSlot? = null
    private val slotLock = Any()
    private val vault get() = activeSlot.vault
    private val vaultDirectory get() = activeSlot.directory.absolutePath
    private val pairingStorage get() = activeSlot.pairingStore
    private val checkpointStorage get() = activeSlot.checkpoint
    private val pairTarget get() = rejoinCandidate ?: activeSlot
    private val preferences = context
    private val notices get() = preferences.getSharedPreferences(
        if (activeSlot.id == "legacy") "pairing-notices" else "pairing-notices-${activeSlot.id}",
        Context.MODE_PRIVATE,
    )
    @Volatile private var openedArchive: MobileRejoinArchive? = null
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
    @Volatile private var foreground = false
    private var pending = false
    private var recordRequests = 0
    @Volatile private var epoch = 0L
    private var restoreInput: BackupDocuments.Import? = null

    init {
        pairingWorker.execute {
            if (!slotBlocked) {
                pairing.cleanInterruptedFirstTransfer(vaultDirectory)
                selection.draft?.let { draft ->
                    val target = VaultSlot(slotContext, pairing, draft.target)
                    pairing.cleanInterruptedFirstTransfer(target.directory.absolutePath)
                }
            }
        }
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
                    slotBlocked -> "UNAVAILABLE"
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
            val current = activeSlot
            val binding = selection.binding
            if (binding == null) {
                // Vault authentication stays available when legacy pairing storage is unavailable.
                val bytes = runCatching { current.pairingStore.read() }.getOrNull()
                try { current.vault.unlock(password, bytes, current.checkpoint) }
                finally { bytes?.fill(0) }
            } else {
                val archive = selection.archives.single { it.slot == current.id }
                val metadata = slotStore.loadArchive(archive.id)
                try {
                    withStoredPairing(current.pairingStore) { bytes ->
                        if (bytes == null || !current.vault.isRejoinSlotBound(bytes, metadata, binding)) {
                            Outcome.UNAVAILABLE
                        } else {
                            current.vault.unlockRejoined(password, bytes, current.checkpoint, metadata, binding)
                        }
                    }
                } finally { metadata.fill(0) }
            }
        }

    private fun startPairingScan(qr: String, promise: Promise) = pairingTask(promise) { generation ->
        val target = pairTarget
        val source = activeSlot
        withStoredPairing(target.pairingStore) { bytes ->
            if (target === source) {
                pairing.pair(generation, qr, Build.MODEL.orEmpty(), bytes, target.pairingStore).name
            } else {
                withStoredPairing(source.pairingStore) { removed ->
                    pairing.pairRejoin(
                        generation, qr, Build.MODEL.orEmpty(), source.vault,
                        checkNotNull(removed), bytes, target.pairingStore,
                    ).name
                }
            }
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
            val target = pairTarget
            val isRejoin = rejoinCandidate != null
            worker.execute {
                try {
                    val running = pairing.stage(null)
                    val stage = if (running == PairingStage.RemovalPending || target.pairingStore.hasPendingRemoval()) {
                        val saved = runCatching {
                            withStoredPairing(target.pairingStore) { bytes -> bytes != null && pairing.isDisconnected(bytes) }
                        }.getOrDefault(false)
                        if (saved) PairingStage.Disconnected else PairingStage.RemovalPending
                    } else if (isRejoin && running != PairingStage.Disconnected &&
                        File(target.directory, "vault.sqlite").isFile
                    ) {
                        withStoredPairing(target.pairingStore) { bytes ->
                            if (bytes != null && pairing.isDisconnected(bytes)) PairingStage.Disconnected
                            else PairingStage.TransferReady
                        }
                    } else if (running == PairingStage.Idle || running == PairingStage.Failed) {
                        withStoredPairing(target.pairingStore) { bytes ->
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
        val target = pairTarget
        withStoredPairing(target.pairingStore) { bytes ->
            bytes != null && pairing.reconnect(generation, bytes, target.pairingStore)
        }
    }

    override fun downloadFirstVault(promise: Promise) = pairingTask(promise) { generation ->
        val target = pairTarget
        val source = activeSlot
        withStoredPairing(target.pairingStore) { bytes ->
            if (target === source) {
                pairing.downloadFirstVault(
                    generation, target.directory.absolutePath, checkNotNull(bytes), target.pairingStore,
                ).name
            } else {
                withStoredPairing(source.pairingStore) { removed ->
                    pairing.downloadRejoinVault(
                        generation, target.directory.absolutePath, source.vault,
                        checkNotNull(removed), checkNotNull(bytes), target.pairingStore,
                    ).name
                }
            }
        }
    }

    override fun installFirstVault(password: String, promise: Promise) = pairingTask(promise) { generation ->
        val target = pairTarget
        val source = activeSlot
        val admitted = epoch
        val result = withStoredPairing(target.pairingStore) { bytes ->
            if (target === source) {
                pairing.installFirstVault(
                    generation, target.vault, checkNotNull(bytes), password, target.pairingStore, target.checkpoint,
                )
            } else {
                withStoredPairing(source.pairingStore) { removed ->
                    pairing.installRejoinVault(
                        generation, source.vault, checkNotNull(removed), target.vault,
                        checkNotNull(bytes), password, target.pairingStore, target.checkpoint,
                        object : RejoinActivation {
                            override fun activate(binding: ByteArray) =
                                activateRejoin(admitted, source, target, binding)
                        },
                    )
                }
            }
        }
        if (activeSlot !== source) {
            source.vault.lock()
            if (!foreground || admitted != epoch) target.vault.lock()
            return@pairingTask if (result.name == "INSTALLED") result.name else "REJOIN_INTERRUPTED"
        }
        result.name
    }

    private fun activateRejoin(admitted: Long, source: VaultSlot, target: VaultSlot, binding: ByteArray): Boolean =
        synchronized(slotLock) {
            val before = selection
            val draft = before.draft
            if (!foreground || epoch != admitted || slotBlocked || activeSlot !== source ||
                rejoinCandidate !== target || draft?.source != source.id || draft.target != target.id ||
                !slotStore.syncDirectory(target.directory)
            ) return@synchronized false

            val next = VaultSelection(
                target.id, binding.copyOf(),
                before.archives + RecoveryArchive(draft.archive, target.id, draft.createdAt),
            )
            val durable = slotStore.save(next)
            if (!durable) {
                // A rename can succeed before directory synchronization fails.
                // Adopt only a complete matching record, and withhold the ACK.
                val observed = runCatching(slotStore::load).getOrNull()
                if (observed?.active != next.active ||
                    observed.binding?.contentEquals(binding) != true
                ) return@synchronized false
            }
            activeSlot = target
            selection = next
            rejoinCandidate = null
            durable
        }

    override fun cancelFirstTransfer(promise: Promise) {
        synchronized(lifecycle) {
            val target = synchronized(slotLock) {
                val candidate = rejoinCandidate
                if (candidate == null && selection.binding != null) {
                    promise.resolve(true)
                    return
                }
                epoch++
                rejoinCandidate = null
                candidate
            }
            pairing.cancel()
            if (target != null) {
                target.vault.lock()
                promise.resolve(true)
            } else {
                val directory = vaultDirectory
                vault.lock()
                pairingWorker.execute {
                    pairing.discardFirstTransfer(directory)
                    promise.resolve(true)
                }
            }
        }
    }

    override fun cancelPairing() {
        synchronized(lifecycle) { pairing.cancel() }
    }

    override fun discardPendingPairing(promise: Promise) = pairingTask(promise) {
        val target = pairTarget
        pairing.cancel()
        target.pairingStore.clearPending(pairing::isVerified)
    }

    private fun canPair() = foreground && !pending && !slotBlocked &&
        (rejoinCandidate != null || vault.status() == Outcome.MISSING)

    private fun <T> withPairingState(action: (ByteArray?) -> T): T =
        withStoredPairing(pairingStorage, action)

    private fun <T> withStoredPairing(store: PairingStorage, action: (ByteArray?) -> T): T {
        val data = store.read()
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
            if (!foreground || slotBlocked || pending || pairingBusy || recordRequests > 0) {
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
                    !foreground || slotBlocked || pending || recordRequests > 0 ->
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
                if (!foreground || slotBlocked || pending || recordRequests > 0 || source == null) {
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
            if (!foreground || slotBlocked || pending || pairingBusy || syncing || current != Outcome.UNLOCKED) {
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

    override fun beginRejoin(promise: Promise) = recordRequest(promise, rejoinPreparation = true) {
        val source = activeSlot
        val admitted = epoch
        check(source.vault.status() == Outcome.UNLOCKED_DISCONNECTED)
        val existing = selection.draft
        val removedCandidate = existing?.let {
            val prior = VaultSlot(slotContext, pairing, it.target)
            withStoredPairing(prior.pairingStore) { bytes -> bytes != null && pairing.isDisconnected(bytes) }
        } == true
        val draft = when {
            existing == null -> slotStore.newDraft(source.id)
            removedCandidate -> existing.copy(target = slotStore.newSlotId())
            else -> existing
        }
        check(draft.source == source.id && selection.archives.size < 64)
        val target = VaultSlot(slotContext, pairing, draft.target)
        if (existing == null) {
            val archive = slotStore.archivePath(draft.archive)
            slotStore.prepareDirectories(target, archive)
            val proof = withStoredPairing(source.pairingStore) { removed ->
                source.vault.createRejoinArchive(archive.absolutePath, checkNotNull(removed), source.checkpoint)
            }
            try {
                if (!slotStore.syncDirectory(checkNotNull(archive.parentFile)) ||
                    !slotStore.saveArchive(draft.archive, proof)
                ) throw IOException("Could not persist archive metadata")
            } finally {
                proof.fill(0)
            }
        } else {
            val archive = slotStore.archivePath(draft.archive)
            if (!archive.isFile) throw IOException("Saved archive is unavailable")
            val proof = slotStore.loadArchive(draft.archive)
            try {
                withStoredPairing(source.pairingStore) { removed ->
                    source.vault.verifyRejoinArchive(archive.absolutePath, checkNotNull(removed), proof)
                }
            } finally {
                proof.fill(0)
            }
            if (removedCandidate) slotStore.prepareDirectories(target, archive)
        }

        synchronized(slotLock) {
            check(activeSlot === source && !slotBlocked)
            if (draft != existing) {
                val updated = selection.copy(draft = draft)
                if (!slotStore.save(updated)) throw IOException("Could not persist the pending rejoin")
                selection = updated
            }
            if (!foreground || epoch != admitted) throw RecordFailure.Interrupted()
            rejoinCandidate = target
        }
        pairing.cancel()
        "READY"
    }

    override fun hasRecoveryArchive(promise: Promise) {
        promise.resolve(foreground && !slotBlocked && selection.archives.isNotEmpty())
    }

    override fun listRecoveryArchives(promise: Promise) = recordRequest(promise) {
        JSONArray().apply {
            selection.archives.asReversed().forEach { archive ->
                put(JSONObject().put("id", archive.id).put("createdAt", archive.createdAt))
            }
        }.toString()
    }

    override fun openRecoveryArchive(id: String, password: String, promise: Promise) = recordRequest(promise) {
        check(selection.archives.any { it.id == id } && vault.status() == Outcome.UNLOCKED)
        val admitted = epoch
        val proof = slotStore.loadArchive(id)
        try {
            val archive = MobileRejoinArchive.open(slotStore.archivePath(id).absolutePath, password, proof)
            synchronized(lifecycle) {
                if (!foreground || epoch != admitted) {
                    archive.lockArchive()
                    archive.close()
                    return@recordRequest "INTERRUPTED"
                }
                closeOpenedArchive()
                openedArchive = archive
            }
            "OPENED"
        } catch (_: RejoinFailure.UnlockFailed) {
            "UNLOCK_FAILED"
        } finally {
            proof.fill(0)
        }
    }

    private fun closeOpenedArchive() {
        val archive = openedArchive
        openedArchive = null
        if (archive != null) {
            archive.lockArchive()
            archive.close()
        }
    }

    override fun closeRecoveryArchive() {
        synchronized(lifecycle) { closeOpenedArchive() }
    }

    private fun statusName(status: RejoinStatus): String = when (status) {
        RejoinStatus.MATCHING -> "matching"
        RejoinStatus.DIFFERENT -> "different"
        RejoinStatus.CURRENT_DELETED -> "deleted"
        RejoinStatus.CURRENT_UNRESOLVED -> "conflict"
        RejoinStatus.ONLY_IN_ARCHIVE -> "archiveOnly"
    }

    private fun encodeToken(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun decodeToken(token: String): ByteArray {
        require(token.matches(Regex("[0-9a-f]{64}")))
        return ByteArray(32) { i -> token.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun recoveryRow(comparison: RejoinComparison, version: RejoinVersion): JSONObject =
        JSONObject().put("id", "${comparison.id}/${version.change}").put("recordId", comparison.id)
            .put("status", statusName(comparison.status)).put("title", version.title ?: "Archived version")
            .put("token", encodeToken(comparison.token)).put("version", version.change)

    private fun recordFields(record: RecordInput?): Any = if (record == null) JSONObject.NULL
        else JSONObject().put("title", record.title).put("login", record.login)
            .put("password", record.password).put("website", record.website)
            .put("notes", record.notes).put("tags", JSONArray(record.tags))

    override fun listRecoveryRecords(promise: Promise) = recordRequest(promise) {
        val archive = checkNotNull(openedArchive)
        JSONArray().apply {
            vault.compareRejoinArchive(archive).forEach { comparison ->
                comparison.versions.filterNot { it.deleted }.forEach { version ->
                    put(recoveryRow(comparison, version))
                }
            }
        }.toString()
    }

    override fun readRecoveryRecord(id: String, promise: Promise) = recordRequest(promise) {
        val archive = checkNotNull(openedArchive)
        val recordId = id.substringBefore('/')
        val versionId = id.substringAfter('/')
        val comparison = vault.compareRejoinArchive(archive).single { it.id == recordId }
        val version = comparison.versions.single { !it.deleted && it.change == versionId }
        val archived = checkNotNull(archive.readVersion(recordId, versionId))
        val current = when (comparison.status) {
            RejoinStatus.MATCHING, RejoinStatus.DIFFERENT -> vault.readRecord(recordId).fields
            else -> null
        }
        recoveryRow(comparison, version)
            .put("archived", recordFields(archived))
            .put("current", recordFields(current)).toString()
    }

    override fun importRecoveryRecords(selections: String, promise: Promise) = recordRequest(promise) {
        val archive = checkNotNull(openedArchive)
        val input = JSONArray(selections)
        require(input.length() in 1..64)
        val chosen = List(input.length()) { index ->
            val selected = input.getJSONObject(index)
            val id = selected.getString("id")
            require(id.count { it == '/' } == 1)
            RejoinSelection(id.substringBefore('/'), id.substringAfter('/'), decodeToken(selected.getString("token")))
        }
        try {
            vault.importRejoinVersions(archive, chosen)
            "IMPORTED"
        } catch (_: RejoinFailure.ConflictChanged) {
            "CHANGED"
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
        rejoinPreparation: Boolean = false,
        action: () -> String
    ) {
        synchronized(lifecycle) {
            if (!foreground || slotBlocked || pending || recordRequests >= 8) {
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
                                        is RejoinFailure.InvalidRecovery ->
                                            if (rejoinPreparation) "REJOIN_VERIFY_FAILED" else "UNAVAILABLE"
                                        is IOException, is RejoinFailure.Unavailable ->
                                            if (rejoinPreparation) "REJOIN_STORAGE_FAILED" else "UNAVAILABLE"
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
            if (!foreground || slotBlocked || pending || pairingBusy || recordRequests > 0) {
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
            rejoinCandidate?.vault?.lock()
            closeOpenedArchive()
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
            rejoinCandidate?.vault?.lock()
            closeOpenedArchive()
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
