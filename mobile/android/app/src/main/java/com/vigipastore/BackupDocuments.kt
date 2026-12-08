package com.vigipastore

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.facebook.react.bridge.BaseActivityEventListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import uniffi.vigipastore_mobile.BackupFailure
import uniffi.vigipastore_mobile.backupSizeLimit

/** Picker state lives on the UI thread; document streams run on the vault worker. */
internal class BackupDocuments(
    private val context: ReactApplicationContext,
    private val worker: ExecutorService,
) : BaseActivityEventListener() {
    private data class Pick(val code: Int, val promise: Promise, val export: File? = null)
    private var pick: Pick? = null
    private val writer = Executors.newSingleThreadExecutor()
    var source: Uri? = null
        private set

    fun choose(promise: Promise) {
        source = null
        launch(Pick(OPEN, promise), Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        })
    }

    fun save(file: File, promise: Promise) {
        launch(Pick(CREATE, promise, file), Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, "VigiPastore.vpgbackup")
        })
    }

    @Suppress("DEPRECATION")
    private fun launch(request: Pick, intent: Intent) {
        if (pick != null) {
            request.export?.delete()
            request.promise.reject("BUSY", "A file picker is already open.")
            return
        }
        pick = request
        try {
            val activity = checkNotNull(context.currentActivity)
            activity.startActivityForResult(intent, request.code)
        } catch (_: Exception) {
            pick = null
            request.export?.delete()
            request.promise.reject("PICKER_UNAVAILABLE", "The Android file picker is unavailable.")
        }
    }

    override fun onActivityResult(activity: Activity, requestCode: Int, resultCode: Int, data: Intent?) {
        val request = pick ?: return
        if (request.code != requestCode) return
        pick = null
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null || uri.scheme != "content") {
            request.export?.delete()
            request.promise.resolve("")
            return
        }
        if (request.export == null) {
            source = uri
            worker.execute { request.promise.resolve(displayName(uri, "Selected backup")) }
            return
        }
        writer.execute { writeExport(uri, request.export, request.promise) }
    }

    class Import {
        private val signal = CancellationSignal()
        private val opened = AtomicReference<ParcelFileDescriptor?>()

        fun cancel() {
            signal.cancel()
            runCatching { opened.get()?.close() }
        }

        fun open(context: ReactApplicationContext, uri: Uri): ParcelFileDescriptor {
            val file = context.contentResolver.openFileDescriptor(uri, "r", signal)
                ?: throw IOException()
            opened.set(file)
            if (signal.isCanceled) {
                file.close()
                signal.throwIfCanceled()
            }
            return file
        }

        fun finished() { opened.set(null) }
    }

    fun stageImport(uri: Uri, file: File, operation: Import, check: () -> Unit) {
        val limit = backupSizeLimit()
        check()
        val descriptor = operation.open(context, uri)
        try {
            ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { source ->
                file.outputStream().use { destination ->
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        check()
                        val count = source.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > limit) throw BackupFailure.LimitExceeded()
                        destination.write(buffer, 0, count)
                    }
                    check()
                }
            }
        } finally {
            operation.finished()
        }
    }

    private fun writeExport(uri: Uri, file: File, promise: Promise) {
        val name = displayName(uri, "VigiPastore.vpgbackup")
        try {
            val output = context.contentResolver.openOutputStream(uri, "w") ?: throw IOException()
            output.use { destination -> file.inputStream().use { it.copyTo(destination) } }
            promise.resolve(name)
        } catch (_: Exception) {
            val removed = runCatching {
                DocumentsContract.deleteDocument(context.contentResolver, uri)
            }.getOrDefault(false)
            if (removed) promise.reject("EXPORT_FAILED", "Could not save the encrypted backup.")
            else promise.reject("PARTIAL_EXPORT", "Could not finish saving ${name}. Remove the incomplete file at the chosen destination.")
        } finally {
            file.delete()
        }
    }

    private fun displayName(uri: Uri, fallback: String): String = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0)?.take(160)?.filterNot { character ->
                character.isISOControl() || Character.getType(character) == Character.FORMAT.toInt()
            }?.ifBlank { null } else null
        } ?: fallback
    }.getOrDefault(fallback)

    fun clearSource() { source = null }

    fun dispose() {
        clearSource()
        pick?.export?.delete()
        pick?.promise?.reject("INTERRUPTED", "The file operation ended.")
        pick = null
        writer.shutdown()
    }

    fun temporaryFile(): File = File(context.cacheDir, "$PREFIX${UUID.randomUUID()}.vpgbackup")

    companion object {
        private const val OPEN = 3401
        private const val CREATE = 3402
        private const val PREFIX = "vigipastore-android-backup-"

        // Run once per process, before React can start any backup work.
        fun cleanAbandonedFiles(cache: File, privateVault: File) {
            cache.listFiles { it.name.startsWith(PREFIX) }?.forEach { it.delete() }
            listOf(cache, privateVault).forEach { parent ->
                parent.listFiles { it.name.startsWith(".vigipastore-stage-") }
                    ?.forEach { it.deleteRecursively() }
            }
        }
    }
}
