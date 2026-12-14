package com.vigipastore

import android.app.Activity
import android.content.Intent
import com.facebook.react.bridge.BaseActivityEventListener
import com.facebook.react.bridge.Promise
import com.journeyapps.barcodescanner.ScanOptions

internal class PairingScan(private val onCode: (String, Promise) -> Unit) : BaseActivityEventListener() {
    private var request: Promise? = null

    fun launch(activity: Activity, promise: Promise) {
        if (request != null) {
            promise.reject("BUSY", "The scanner is already open.")
            return
        }
        val options = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Scan the invitation on the other device")
            setBeepEnabled(false)
            setBarcodeImageEnabled(false)
            setOrientationLocked(false)
        }
        try {
            request = promise
            @Suppress("DEPRECATION")
            activity.startActivityForResult(options.createScanIntent(activity), REQUEST)
        } catch (_: Exception) {
            request = null
            promise.reject("PAIRING_UNAVAILABLE", "The scanner could not open.")
        }
    }

    override fun onActivityResult(activity: Activity, requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQUEST) return
        val promise = request ?: return
        request = null
        val qr = if (resultCode == Activity.RESULT_OK) data?.getStringExtra("SCAN_RESULT") else null
        if (qr == null) {
            promise.resolve("CANCELLED")
        } else if (qr.length > 1024 || !qr.startsWith("vpgpair1:")) {
            promise.reject("INVALID_QR", "Scan a VigiPastore pairing invitation.")
        } else {
            onCode(qr, promise)
        }
    }

    fun dispose() {
        request?.resolve("CANCELLED")
        request = null
    }

    private companion object {
        const val REQUEST = 4135
    }
}
