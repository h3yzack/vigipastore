package com.vigipastore

import android.content.Context
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import java.io.File
import java.io.IOException
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import uniffi.vigipastore_mobile.MobilePairing
import uniffi.vigipastore_mobile.MobileVault

internal data class RecoveryArchive(val id: String, val slot: String, val createdAt: Long)
internal data class RejoinDraft(val source: String, val target: String, val archive: String, val createdAt: Long)

internal data class VaultSelection(
    val active: String = "legacy",
    val binding: ByteArray? = null,
    val archives: List<RecoveryArchive> = emptyList(),
    val draft: RejoinDraft? = null,
)

// Resolve any Android-provided alias for the app's data directory before
// checking child paths. A redirect inside the app directory is still rejected.
private fun vaultStorageRoot(context: Context): File = context.noBackupFilesDir.canonicalFile

internal class VaultSlot(context: Context, pairing: MobilePairing, val id: String) {
    private val scope = if (id == "legacy") "" else ".$id"
    val directory: File = if (id == "legacy") context.noBackupFilesDir
        else File(vaultStorageRoot(context), "vault-slots/$id")
    val vault = MobileVault(directory.absolutePath)
    val pairingStore = PairingStorage(context, pairing::isDisconnected, scope)
    val checkpoint = CheckpointStorage(context, scope)
}

internal class VaultSlots(private val context: Context) {
    private val selectionFile = ProtectedFile(
        context, "vault-selection.v1", "vigipastore-vault-selection-v1",
        "com.vigipastore.vault-selection.v1", 48 * 1024,
    )

    private val idPattern = Regex("[a-f0-9]{32}")

    fun validId(id: String) = idPattern.matches(id)

    fun newSlotId() = UUID.randomUUID().toString().replace("-", "")

    fun newDraft(source: String): RejoinDraft {
        val id = newSlotId()
        return RejoinDraft(source, id, id, System.currentTimeMillis())
    }

    fun archivePath(id: String): File {
        require(validId(id))
        return File(vaultStorageRoot(context), "rejoin-archives/$id.sqlite")
    }

    private fun metadataFile(id: String): ProtectedFile {
        require(validId(id))
        return ProtectedFile(
            context, "rejoin-archive-$id.v1", "vigipastore-rejoin-archive-v1",
            "com.vigipastore.rejoin-archive.v1.$id", 48 * 1024,
        )
    }

    fun loadArchive(id: String): ByteArray =
        metadataFile(id).read() ?: throw IOException("Archive proof is unavailable")

    fun saveArchive(id: String, bytes: ByteArray): Boolean =
        metadataFile(id).save(bytes) && syncDirectory(context.noBackupFilesDir)

    fun prepareDirectories(target: VaultSlot, archive: File) {
        for (directory in listOf(target.directory, checkNotNull(archive.parentFile))) {
            if (directory.canonicalFile != directory.absoluteFile ||
                (!directory.isDirectory && !directory.mkdirs())
            ) throw IOException("Could not prepare a private directory")
        }
        if (!syncDirectory(vaultStorageRoot(context)) ||
            !syncDirectory(checkNotNull(target.directory.parentFile))
        ) throw IOException("Could not persist the private directories")
    }

    fun load(): VaultSelection {
        val bytes = selectionFile.read() ?: return VaultSelection()
        try {
            val json = JSONObject(bytes.toString(Charsets.UTF_8))
            require(json.getInt("version") == 1)
            val active = json.getString("active")
            require(active == "legacy" || validId(active))
            val binding = if (json.isNull("binding")) null
                else Base64.decode(json.getString("binding"), Base64.NO_WRAP)
            require((active == "legacy") == (binding == null))
            require(binding == null || binding.size in 1..4096)
            val archives = json.getJSONArray("archives")
            require(archives.length() <= 64)
            val saved = List(archives.length()) { i ->
                val archive = archives.getJSONObject(i)
                RecoveryArchive(archive.getString("id"), archive.getString("slot"), archive.getLong("createdAt")).also {
                    require(validId(it.id) && validId(it.slot) && it.createdAt >= 0)
                }
            }
            require(saved.distinctBy { it.id }.size == saved.size)
            require(saved.distinctBy { it.slot }.size == saved.size)
            require(active == "legacy" || saved.any { it.slot == active })
            val draft = json.optJSONObject("draft")?.let {
                RejoinDraft(it.getString("source"), it.getString("target"), it.getString("archive"), it.getLong("createdAt"))
            }
            if (draft != null) {
                require(draft.source == active && validId(draft.target) && validId(draft.archive) && draft.createdAt >= 0)
                require(saved.none { it.id == draft.archive || it.slot == draft.target } && draft.target != active)
            }
            return VaultSelection(active, binding, saved, draft)
        } finally {
            bytes.fill(0)
        }
    }

    fun save(selection: VaultSelection): Boolean {
        val archives = JSONArray().apply {
            selection.archives.forEach {
                put(JSONObject().put("id", it.id).put("slot", it.slot).put("createdAt", it.createdAt))
            }
        }
        val draft = selection.draft?.let {
            JSONObject().put("source", it.source).put("target", it.target)
                .put("archive", it.archive).put("createdAt", it.createdAt)
        }
        val binding = selection.binding?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
        val bytes = JSONObject().put("version", 1).put("active", selection.active)
            .put("binding", binding ?: JSONObject.NULL).put("archives", archives)
            .put("draft", draft ?: JSONObject.NULL).toString().toByteArray(Charsets.UTF_8)
        return selectionFile.save(bytes) && syncDirectory(context.noBackupFilesDir)
    }

    fun syncDirectory(directory: File): Boolean = runCatching {
        check(directory.isDirectory)
        val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }.isSuccess
}
