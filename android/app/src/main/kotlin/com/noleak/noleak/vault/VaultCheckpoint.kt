package com.noleak.noleak.vault

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * One Android Keystore key per private registry filename. A restored backup
 * gets a different filename and establishes its own baseline on first unlock.
 * Keep the exact next root during a commit so that a crash between fsync and
 * the final checkpoint cannot force a comparison of sequence numbers alone.
 * Calls are serialized by VaultEngine. No passwords or data keys are stored.
 */
internal class VaultCheckpoint(context: Context, path: String) {
    private val name = File(path).name
    private val alias = "noleak.root.v1.$name"
    private val file = AtomicFile(File(context.noBackupFilesDir, alias))

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generate(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).build())
        return generator.generateKey()
    }

    private fun sign(key: SecretKey, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(key)
            doFinal(data)
        }

    private fun read(): ByteArray? = try {
        file.openRead().use { input ->
            check(input.channel.size() == 96L)
            ByteArray(96).also { java.io.DataInputStream(input).readFully(it) }
        }
    } catch (_: FileNotFoundException) {
        null
    }

    fun update(digest: ByteArray, operation: Int): Int {
        require(digest.size == 32 && operation in 0..2)
        val keystore = store()
        val key = keystore.getKey(alias, null) as? SecretKey
        val record = read()
        check((key == null) == (record == null))
        val zero = ByteArray(32)
        var current = zero
        var staged = zero
        if (record != null) {
            val expected = sign(checkNotNull(key), record.copyOfRange(0, 64))
            check(MessageDigest.isEqual(expected, record.copyOfRange(64, 96)))
            current = record.copyOfRange(0, 32)
            staged = record.copyOfRange(32, 64)
        }
        if (operation == 0) {
            return when {
                !staged.contentEquals(zero) && staged.contentEquals(digest) -> 2
                current.contentEquals(zero) -> 0
                current.contentEquals(digest) -> 1
                else -> VaultEngine.VAULT_ERR_STATE_MISMATCH
            }
        }
        val data = if (operation == 1) current + digest else digest + zero
        try {
            val bytes = data + sign(key ?: generate(), data)
            val output = file.startWrite()
            try {
                output.write(bytes)
                output.fd.sync()
                file.finishWrite(output)
            } catch (e: Exception) {
                file.failWrite(output)
                throw e
            }
            check(bytes.contentEquals(read()))
        } catch (e: Exception) {
            if (key == null && read() == null) keystore.deleteEntry(alias)
            throw e
        }
        return VaultEngine.VAULT_OK
    }

    fun delete() {
        file.delete()
        store().deleteEntry(alias)
    }
}
