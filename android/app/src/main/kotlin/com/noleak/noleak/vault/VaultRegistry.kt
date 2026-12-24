package com.noleak.noleak.vault

import android.content.Context
import org.json.JSONArray
import com.noleak.noleak.security.SecureLog
import com.noleak.noleak.security.RegistryCrypto
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.util.UUID

/**
 * VaultRegistry - Manages multiple vaults on device
 * 
 * SECURITY:
 * - Registry is encrypted using Android Keystore
 * - Metadata (id, filename, timestamp) is protected at rest
 * - Falls back to plaintext if Keystore unavailable (legacy devices)
 */
class VaultRegistry private constructor(private val context: Context) {
    
    companion object {
        private const val TAG = "VaultRegistry"
        private const val REGISTRY_FILE = "vault_registry.enc"  // Encrypted registry
        private const val LEGACY_REGISTRY_FILE = "vault_registry.json"  // Old plaintext
        const val MAX_VAULTS = 25
        
        @Volatile
        private var instance: VaultRegistry? = null
        
        fun getInstance(context: Context): VaultRegistry {
            return instance ?: synchronized(this) {
                instance ?: VaultRegistry(context.applicationContext).also {
                    instance = it
                }
            }
        }
    }
    
    private val registryFile: File
        get() = File(context.filesDir, REGISTRY_FILE)
    
    private val legacyRegistryFile: File
        get() = File(context.filesDir, LEGACY_REGISTRY_FILE)
    
    private val vaultDir: File
        get() {
            val dir = File(context.filesDir, "vault")
            if (!dir.exists()) dir.mkdirs()
            return dir
        }

    fun legacyPath(): String = File(vaultDir, "vault.dat").absolutePath

    fun createImportTempFile(): File = File(vaultDir, ".import_${UUID.randomUUID()}.tmp")

    private fun localVaultFile(name: String): File? {
        if (!name.endsWith(".dat", ignoreCase = true) || '/' in name || '\\' in name ||
            '\u0000' in name) return null
        val file = File(vaultDir, name)
        if (!file.isFile) return null
        return runCatching {
            // Refuse symlinks, including links to another registered vault.
            file.takeIf { it.canonicalFile == File(vaultDir.canonicalFile, name) }
        }.getOrNull()
    }

    private fun listVaultsFromDisk(): List<VaultMetadata> {
        val files = vaultDir.listFiles { file ->
            localVaultFile(file.name) != null
        } ?: return emptyList()

        return files.map { file ->
            VaultMetadata(
                id = file.name,
                filename = file.name,
                createdAt = file.lastModified(),
                sizeBytes = file.length()
            )
        }
    }
    
    /**
     * Data class for vault metadata in registry
     */
    data class VaultMetadata(
        val id: String,
        val filename: String,
        val createdAt: Long,
        val sizeBytes: Long = 0
    )
    
    /**
     * Load all vault metadata from registry
     * SECURITY: Reads encrypted registry, falls back to legacy plaintext if needed
     */
    @Synchronized
    fun listVaults(): List<VaultMetadata> {
        // Try encrypted registry first
        if (registryFile.exists()) {
            return try {
                val encrypted = registryFile.readText()
                val json = RegistryCrypto.decrypt(encrypted)
                if (json != null) {
                    parseRegistryJson(json)
                } else {
                    SecureLog.e(TAG, "Failed to decrypt registry")
                    listVaultsFromDisk()
                }
            } catch (e: Exception) {
                SecureLog.e(TAG, "Failed to load encrypted registry")
                listVaultsFromDisk()
            }
        }
        
        // Check for legacy plaintext registry and migrate
        if (legacyRegistryFile.exists()) {
            return try {
                val json = legacyRegistryFile.readText()
                val vaults = parseRegistryJson(json)
                // Migrate to encrypted
                saveRegistry(vaults)
                // Delete legacy plaintext file regardless of result
                legacyRegistryFile.delete()
                SecureLog.i(TAG, "Migrated plaintext registry to encrypted")
                vaults
            } catch (e: Exception) {
                SecureLog.e(TAG, "Failed to migrate legacy registry")
                listVaultsFromDisk()
            }
        }
        
        // Check for legacy single vault
        val legacyVault = localVaultFile("vault.dat")
        if (legacyVault != null) {
            val vaultId = UUID.randomUUID().toString()
            val metadata = VaultMetadata(
                id = vaultId,
                filename = "vault.dat",
                createdAt = legacyVault.lastModified(),
                sizeBytes = legacyVault.length()
            )
            saveRegistry(listOf(metadata))
            SecureLog.i(TAG, "Migrated legacy vault to registry")
            return listOf(metadata)
        }

        return listVaultsFromDisk()
    }
    
    /**
     * Parse JSON registry data
     */
    private fun parseRegistryJson(json: String): List<VaultMetadata> {
        val array = JSONArray(json)
        val vaults = mutableListOf<VaultMetadata>()
        
        for (i in 0 until array.length()) {
            val obj = array.getJSONObject(i)
            val filename = obj.getString("filename")
            val vaultFile = localVaultFile(filename)
            if (vaultFile != null) {
                vaults.add(VaultMetadata(
                    id = obj.getString("id"),
                    filename = filename,
                    createdAt = obj.getLong("createdAt"),
                    sizeBytes = vaultFile.length()
                ))
            }
        }
        return vaults
    }
    
    /**
     * Save registry to encrypted file
     * SECURITY: Uses Android Keystore for encryption
     */
    private fun saveRegistry(vaults: List<VaultMetadata>): Boolean {
        try {
            val array = JSONArray()
            vaults.forEach { vault ->
                val obj = JSONObject().apply {
                    put("id", vault.id)
                    put("filename", vault.filename)
                    put("createdAt", vault.createdAt)
                }
                array.put(obj)
            }
            
            val json = array.toString()
            val encrypted = RegistryCrypto.encrypt(json)
            
            if (encrypted != null) {
                val tmp = File.createTempFile("vault_registry_", ".tmp", context.filesDir)
                try {
                    tmp.outputStream().use {
                        it.write(encrypted.toByteArray(Charsets.UTF_8))
                        it.fd.sync()
                    }
                    if (!tmp.renameTo(registryFile)) return false
                } finally {
                    tmp.delete()
                }
                if (legacyRegistryFile.exists()) {
                    legacyRegistryFile.delete()
                }
                return true
            } else {
                SecureLog.e(TAG, "Failed to encrypt registry, not saving plaintext")
                return false
            }
        } catch (e: Exception) {
            SecureLog.e(TAG, "Failed to save registry")
            return false
        }
    }
    
    /**
     * Check if can add more vaults
     */
    fun canAddVault(): Boolean {
        return listVaults().size < MAX_VAULTS
    }
    
    /**
     * Generate random vault filename using UUID
     * This prevents metadata leak through filename patterns
     */
    private fun nextVaultFilename(): String {
        // Generate cryptographically random filename (no patterns = no leak)
        val randomBytes = ByteArray(16)
        java.security.SecureRandom().nextBytes(randomBytes)
        val hexString = randomBytes.joinToString("") { "%02x".format(it) }
        return "$hexString.dat"
    }
    
    /**
     * Create a new vault entry in registry
     * Returns vault ID and path
     */
    @Synchronized
    fun createVaultEntry(): Pair<String, String>? {
        if (!canAddVault()) {
            SecureLog.e(TAG, "Maximum vaults reached")
            return null
        }

        val vaultId = UUID.randomUUID().toString()
        val filename = nextVaultFilename()
        val vaultPath = File(vaultDir, filename).absolutePath
        
        val metadata = VaultMetadata(
            id = vaultId,
            filename = filename,
            createdAt = System.currentTimeMillis()
        )
        
        val existing = listVaults().toMutableList()
        existing.add(metadata)
        val saved = saveRegistry(existing)

        val finalId = if (saved) vaultId else filename
        if (!saved) {
            SecureLog.e(TAG, "Registry unavailable, falling back to filename ID")
        }
        SecureLog.i(TAG, "Created vault entry: $finalId -> $filename")
        return Pair(finalId, vaultPath)
    }
    
    /**
     * Get vault path by ID
     */
    fun getVaultPath(vaultId: String): String? {
        // Disk fallback IDs must also match an entry returned by listVaults().
        val vault = listVaults().singleOrNull { it.id == vaultId } ?: return null
        return localVaultFile(vault.filename)?.absolutePath
    }

    /**
     * Delete vault from registry and disk
     */
    @Synchronized
    fun deleteVault(vaultId: String): Boolean {
        val vaults = listVaults().toMutableList()
        val vault = vaults.singleOrNull { it.id == vaultId } ?: return false
        val vaultFile = localVaultFile(vault.filename) ?: return false
        if (vaultFile.exists()) {
            // Best-effort overwrite before unlinking. Continue deleting if an
            // in-place overwrite fails (for example, on a full filesystem).
            try {
                val buffer = ByteArray(64 * 1024)
                val random = java.security.SecureRandom()
                var remaining = vaultFile.length()
                RandomAccessFile(vaultFile, "rw").use { file ->
                    file.seek(0)
                    while (remaining > 0) {
                        val toWrite = minOf(remaining, buffer.size.toLong()).toInt()
                        random.nextBytes(buffer)
                        file.write(buffer, 0, toWrite)
                        remaining -= toWrite
                    }
                    file.fd.sync()
                }
            } catch (e: Exception) {
                SecureLog.w(TAG, "Best-effort overwrite skipped: ${e.javaClass.simpleName}")
            }
            if (!vaultFile.delete()) {
                SecureLog.e(TAG, "Failed to delete vault file")
                return false
            }
        }
        runCatching { File("${vaultFile.absolutePath}.tmp").delete() }
        
        runCatching { VaultCheckpoint(context, vaultFile.absolutePath).delete() }
        KdfPrompt.forget(context, vaultFile)
        context.getSharedPreferences("vault_cleanup", Context.MODE_PRIVATE)
            .edit().remove(vaultFile.name).apply()
        // Remove from registry
        vaults.removeIf { it.id == vaultId || it.filename == vault.filename }
        if (!saveRegistry(vaults)) return false
        
        SecureLog.i(TAG, "Deleted vault: $vaultId")
        return true
    }
    
    /**
     * Add imported vault to registry
     */
    @Synchronized
    fun addImportedVault(vaultPath: String): VaultMetadata? {
        val existing = listVaults().toMutableList()
        if (existing.size >= MAX_VAULTS) return null

        // Only consume private staging files. A .dat path is never an import
        // source or a replacement destination for another vault.
        val staged = File(vaultPath)
        if (!staged.isFile || staged.parentFile != vaultDir ||
            !staged.name.startsWith(".import_") || !staged.name.endsWith(".tmp")) return null
        val targetFile = File(vaultDir, nextVaultFilename())
        if (targetFile.exists() || !staged.renameTo(targetFile)) return null
        val vaultId = UUID.randomUUID().toString()
        val metadata = VaultMetadata(
            id = vaultId,
            filename = targetFile.name,
            createdAt = System.currentTimeMillis(),
            sizeBytes = targetFile.length()
        )

        existing.add(metadata)
        if (!saveRegistry(existing)) {
            // The selected document and all prior registry entries are intact.
            if (!targetFile.renameTo(staged)) targetFile.delete()
            return null
        }
        return metadata
    }
    
    /**
     * Get vault metadata by ID
     */
    fun getVault(vaultId: String): VaultMetadata? {
        return listVaults().find { it.id == vaultId }
    }
}
