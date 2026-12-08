package com.vigipastore

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import java.util.UUID

/** Called on the UI thread. Tracks only the identity of our clipboard entry. */
internal class VaultClipboard(context: Context) {
    private val clipboard = context.getSystemService(ClipboardManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var marker: String? = null
    private var deadline = 0L
    private var clearPending = false
    private val expiry = Runnable { clear() }

    fun copy(value: String, password: Boolean) {
        val entry = ClipData.newPlainText(
            if (password) "VigiPastore password" else "VigiPastore username", value
        )
        val token = UUID.randomUUID().toString()
        if (password && android.os.Build.VERSION.SDK_INT >= 24) {
            entry.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
                putString("com.vigipastore.clipboard_token", token)
            }
        }
        checkNotNull(clipboard).setPrimaryClip(entry)
        handler.removeCallbacks(expiry)
        marker = if (password) token else null
        clearPending = false
        deadline = SystemClock.elapsedRealtime() + 30_000
        if (password) handler.postDelayed(expiry, 30_000)
    }

    fun clear() {
        val current = marker ?: return
        val clipboard = clipboard ?: return
        clearPending = true
        val description = try {
            clipboard.primaryClipDescription
        } catch (_: SecurityException) {
            return
        }
        // Android may return null while the window lacks input focus.
        if (description == null) return
        try {
            if (description.extras?.getString("com.vigipastore.clipboard_token") == current) {
                if (android.os.Build.VERSION.SDK_INT >= 28) clipboard.clearPrimaryClip()
                else clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            marker = null
            clearPending = false
            handler.removeCallbacks(expiry)
        } catch (_: SecurityException) {
            // Retry when the app next has focus.
        }
    }

    fun onWindowFocus() {
        if (clearPending || SystemClock.elapsedRealtime() >= deadline) clear()
    }
}
