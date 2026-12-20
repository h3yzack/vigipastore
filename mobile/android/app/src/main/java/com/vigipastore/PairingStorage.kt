package com.vigipastore

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.vigipastore_mobile.CheckpointFailure
import uniffi.vigipastore_mobile.ProtectedCheckpoint
import uniffi.vigipastore_mobile.ProtectedPairingStorage

internal class PairingStorage(
    context: Context,
    private val isDisconnected: (ByteArray) -> Boolean,
    scope: String = "",
) : ProtectedPairingStorage {
    private val storage = ProtectedFile(
        context, "pairing.v1" + scope, "vigipastore-lan-pairing-v1" + scope, "com.vigipastore.lan-pairing.v1" + scope, 24 * 1024,
    )
    private val removal = ProtectedFile(
        context, "pairing-removal.v1" + scope, "vigipastore-lan-removal-v1" + scope, "com.vigipastore.lan-removal.v1" + scope, 48 * 1024,
    )
    private var pendingRemoval: ByteArray? = null

    @Synchronized
    fun hasPendingRemoval() = pendingRemoval != null

    @Synchronized
    fun read(): ByteArray? {
        val pending = pendingRemoval
        if (pending != null) {
            val result = pending.copyOf()
            if (!persistPendingRemoval()) {
                result.fill(0)
                throw IOException("Verified removal could not be saved")
            }
            return result
        }
        return readStored()
    }

    @Synchronized
    override fun save(bytes: ByteArray): Boolean {
        try {
            val pending = pendingRemoval
            if (pending != null) return pending.contentEquals(bytes) && persistPendingRemoval()
            val disconnected = isDisconnected(bytes)
            val saved = try {
                readStored()
            } catch (failure: Exception) {
                if (!disconnected) throw failure
                null
            }
            if (saved != null) {
                try {
                    if (isDisconnected(saved)) return saved.contentEquals(bytes)
                } finally {
                    saved.fill(0)
                }
            }
            if (!disconnected) return storage.save(bytes)
            // A failed write remains sticky in this process, and subsequent
            // reads retry it. Never fall back to the pre-removal identity.
            pendingRemoval = bytes.copyOf()
            return persistPendingRemoval()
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
            return !isDisconnected(bytes) && !isVerified(bytes) && storage.delete()
        } finally {
            bytes.fill(0)
        }
    }

    private fun readStored(): ByteArray? = try {
        removal.read() ?: storage.read()
    } catch (failure: Exception) {
        // The original protected file can carry the same signed proof when
        // the dedicated removal file or its key is unavailable.
        val fallback = storage.read()
        if (fallback != null && isDisconnected(fallback)) fallback
        else {
            fallback?.fill(0)
            throw failure
        }
    }

    private fun persistPendingRemoval(): Boolean {
        val bytes = checkNotNull(pendingRemoval)
        if (!removal.save(bytes.copyOf()) && !storage.save(bytes.copyOf())) return false
        bytes.fill(0)
        pendingRemoval = null
        return true
    }
}

internal class CheckpointStorage(context: Context, scope: String = "") : ProtectedCheckpoint {
    // Rust validates the decrypted checkpoint against the vault, group and device.
    private val storage = ProtectedFile(
        context, "origin-checkpoint.v1" + scope, "vigipastore-origin-checkpoint-v1" + scope,
        "com.vigipastore.origin-checkpoint.v1" + scope, 4 * 1024,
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

internal class ProtectedFile(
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
