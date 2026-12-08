package com.vigipastore

import com.facebook.react.bridge.LifecycleEventListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.common.LifecycleState
import java.util.concurrent.Executors
import uniffi.vigipastore_mobile.MobileVault
import uniffi.vigipastore_mobile.Outcome

class VaultModule(context: ReactApplicationContext) :
    NativeVaultSpec(context), LifecycleEventListener {
    private val vault = MobileVault(context.noBackupFilesDir.absolutePath)
    private val worker = Executors.newSingleThreadExecutor()
    private val lifecycle = Any()
    private var foreground = false
    private var pending = false
    private var epoch = 0L

    init {
        UiThreadUtil.runOnUiThread {
            context.addLifecycleEventListener(this)
            onHostResume()
        }
    }

    override fun getName() = NAME

    override fun status(promise: Promise) {
        UiThreadUtil.runOnUiThread {
            synchronized(lifecycle) {
                promise.resolve(if (foreground && !pending) vault.status().name else "LOCKED")
            }
        }
    }

    override fun create(password: String, confirmation: String, promise: Promise) =
        submit(promise) { vault.create(password, confirmation) }

    override fun unlock(password: String, promise: Promise) =
        submit(promise) { vault.unlock(password) }

    // Admission and native publication are separate. If a lifecycle change
    // races the native call, the worker discards the session before replying.
    private fun submit(promise: Promise, action: () -> Outcome) {
        synchronized(lifecycle) {
            if (!foreground || pending) {
                promise.resolve(if (pending) "BUSY" else "INTERRUPTED")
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
            promise.resolve(vault.status().name)
        }
    }

    override fun onHostResume() {
        synchronized(lifecycle) {
            foreground = reactApplicationContext.lifecycleState == LifecycleState.RESUMED
        }
    }

    override fun onHostPause() {
        synchronized(lifecycle) {
            foreground = false
            epoch++
            vault.lock()
        }
    }

    override fun onHostDestroy() = onHostPause()

    override fun invalidate() {
        onHostPause()
        reactApplicationContext.removeLifecycleEventListener(this)
        worker.shutdown()
        super.invalidate()
    }

    companion object {
        const val NAME = "NativeVault"
    }
}
