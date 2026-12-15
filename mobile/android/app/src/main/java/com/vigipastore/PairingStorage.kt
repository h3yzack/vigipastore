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
import uniffi.vigipastore_mobile.CheckpointFailure
import uniffi.vigipastore_mobile.ProtectedCheckpoint
import uniffi.vigipastore_mobile.ProtectedPairingStorage

internal class PairingStorage(context: Context) : ProtectedPairingStorage {
    private val storage = ProtectedFile(
        context, "pairing.v1", "vigipastore-lan-pairing-v1", "com.vigipastore.lan-pairing.v1", 24 * 1024,
    )

    @Synchronized
    fun read() = storage.read()

    @Synchronized
    override fun save(bytes: ByteArray) = storage.save(bytes)

    @Synchronized
    fun clearPending(isVerified: (ByteArray) -> Boolean): Boolean {
        val bytes = storage.read() ?: return true
        try {
            return !isVerified(bytes) && storage.delete()
        } finally {
            bytes.fill(0)
        }
    }
}

internal class CheckpointStorage(context: Context) : ProtectedCheckpoint {
    // Rust validates the decrypted checkpoint against the vault, group and device.
    private val storage = ProtectedFile(
        context, "origin-checkpoint.v1", "vigipastore-origin-checkpoint-v1",
        "com.vigipastore.origin-checkpoint.v1", 4 * 1024,
    )

    @Synchronized
    override fun load(): ByteArray? = try {
        storage.read()
    } catch (_: Exception) {
        throw CheckpointFailure.Unavailable()
    }

    @Synchronized
    override fun save(bytes: ByteArray) = storage.save(bytes)
}

private class ProtectedFile(
    context: Context, name: String, private val alias: String, domain: String, private val maxBytes: Int,
) {
    private val file = AtomicFile(File(context.noBackupFilesDir, name))
    private val aad = domain.toByteArray(Charsets.US_ASCII)

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(alias, null)
        if (existing is SecretKey) return existing
        check(create && existing == null)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build())
            generateKey()
        }
    }

    fun read(): ByteArray? {
        val source = try {
            file.openRead()
        } catch (missing: FileNotFoundException) {
            if (file.baseFile.exists()) throw missing
            return null
        }
        val content = source.use { input ->
            val buffer = ByteArray(maxBytes + OVERHEAD + 1)
            var offset = 0
            while (offset < buffer.size) {
                val read = input.read(buffer, offset, buffer.size - offset)
                if (read == -1) break
                offset += read
            }
            buffer.copyOf(offset)
        }
        require(content.size in (OVERHEAD + 1)..(maxBytes + OVERHEAD) && content[0] == 1.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, content, 1, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(content, 13, content.size - 13)
    }

    fun save(bytes: ByteArray): Boolean {
        try {
            require(bytes.size in 1..maxBytes)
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

    fun delete(): Boolean {
        file.delete()
        return !file.baseFile.exists()
    }

    private companion object {
        // One version byte, a 12-byte nonce and a 16-byte authentication tag.
        const val OVERHEAD = 29
    }
}
