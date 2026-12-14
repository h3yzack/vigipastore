package com.vigipastore

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.vigipastore_mobile.ProtectedPairingStorage

internal class PairingStorage(context: Context) : ProtectedPairingStorage {
    private val file = AtomicFile(File(context.noBackupFilesDir, "pairing.v1"))
    private val aad = "com.vigipastore.lan-pairing.v1".toByteArray(Charsets.US_ASCII)

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(ALIAS, null)
        if (existing is SecretKey) return existing
        check(create && existing == null)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build())
            generateKey()
        }
    }

    @Synchronized
    fun read(): ByteArray? {
        val source = try {
            file.openRead()
        } catch (missing: FileNotFoundException) {
            if (file.baseFile.exists()) throw missing
            return null
        }
        val content = source.use { input ->
            val buffer = ByteArray(MAX + 1)
            var offset = 0
            while (offset < buffer.size) {
                val read = input.read(buffer, offset, buffer.size - offset)
                if (read == -1) break
                offset += read
            }
            buffer.copyOf(offset)
        }
        require(content.size in 29..MAX && content[0] == 1.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, content, 1, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(content, 13, content.size - 13)
    }

    @Synchronized
    override fun save(bytes: ByteArray): Boolean {
        try {
            require(bytes.size in 1..(MAX - 29))
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(!file.baseFile.exists()))
            cipher.updateAAD(aad)
            val ciphertext = cipher.doFinal(bytes)
            require(cipher.iv.size == 12)
            val output = file.startWrite()
            try {
                output.write(1)
                output.write(cipher.iv)
                output.write(ciphertext)
                output.fd.sync()
                file.finishWrite(output)
            } catch (failure: Exception) {
                file.failWrite(output)
                throw failure
            }
            val persisted = read() ?: return false
            try { return persisted.contentEquals(bytes) } finally { persisted.fill(0) }
        } catch (_: Exception) {
            return false
        } finally {
            bytes.fill(0)
        }
    }

    @Synchronized
    fun clearPending(isVerified: (ByteArray) -> Boolean): Boolean {
        val bytes = read() ?: return true
        try {
            if (isVerified(bytes)) return false
            file.delete()
            return !file.baseFile.exists()
        } finally {
            bytes.fill(0)
        }
    }

    private companion object {
        const val ALIAS = "vigipastore-lan-pairing-v1"
        const val MAX = 24 * 1024 + 29
    }
}
