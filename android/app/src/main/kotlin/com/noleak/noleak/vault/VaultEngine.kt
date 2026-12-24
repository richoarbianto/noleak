package com.noleak.noleak.vault

import android.content.Context
import android.os.SystemClock
import java.io.File
import java.util.concurrent.atomic.AtomicLong
import com.noleak.noleak.security.SecureLog

/**
 * VaultEngine - Kotlin wrapper for native vault operations
 * 
 * All cryptographic operations are performed in native code (C/libsodium)
 */
class VaultEngine private constructor(private val context: Context) {
    
    companion object {
        // Error codes (must match vault_engine.h)
        const val VAULT_OK = 0
        const val VAULT_ERR_INVALID_PARAM = -1
        const val VAULT_ERR_MEMORY = -2
        const val VAULT_ERR_IO = -3
        const val VAULT_ERR_CRYPTO = -4
        const val VAULT_ERR_AUTH_FAIL = -5
        const val VAULT_ERR_CORRUPTED = -6
        const val VAULT_ERR_NOT_FOUND = -7
        const val VAULT_ERR_ALREADY_EXISTS = -8
        const val VAULT_ERR_NOT_OPEN = -9
        const val VAULT_ERR_WEAK_PASSPHRASE = -10
        const val VAULT_ERR_RETIREMENT_PENDING = -11
        const val VAULT_ERR_STATE_MISMATCH = -12
        const val VAULT_ERR_NO_SPACE = -13
        
        // File types
        const val FILE_TYPE_TXT = 1
        const val FILE_TYPE_IMG = 2
        const val FILE_TYPE_VIDEO = 3
        
        // Use the same validator at the channel boundary and in create/change.
        @JvmStatic external fun newPassphraseRating(passphrase: ByteArray): Int
        
        // SECURITY: Secure random for zeroization
        private val secureRandom = java.security.SecureRandom()
        
        /**
         * SECURITY: Securely zeroize a byte array
         * Overwrites with random data then zeros
         */
        fun secureZeroize(data: ByteArray?) {
            if (data == null || data.isEmpty()) return
            secureRandom.nextBytes(data)
            data.fill(0)
        }
        
        init {
            System.loadLibrary("vault_engine")
        }
        
        @Volatile
        private var instance: VaultEngine? = null
        
        fun getInstance(context: Context): VaultEngine {
            return instance ?: synchronized(this) {
                instance ?: VaultEngine(context.applicationContext).also {
                    instance = it
                }
            }
        }
    }
    
    // Native methods
    private external fun nativeInit(): Int
    private external fun nativeSetKdfProfile(
        totalRamMb: Long,
        availableRamMb: Long,
        isLowRamDevice: Boolean,
        is64BitProcess: Boolean
    )
    private external fun nativeGetKdfInfo(): LongArray?
    private external fun nativeInspectKdfInfo(path: String): LongArray?
    private external fun nativeCreate(path: String, passphrase: ByteArray, bytes: Int, passes: Int): Int
    private external fun nativeMeasureKdf(): Int
    private external fun nativeUpgradeKdf(passphrase: ByteArray, bytes: Int, passes: Int): Int
    private external fun nativeOpen(path: String, passphrase: ByteArray): Int
    private external fun nativeVerifyPassword(passphrase: ByteArray): Int
    private external fun nativeClose()
    private external fun nativeIsOpen(): Boolean
    private external fun nativeImportFile(data: ByteArray, type: Int, name: String, mime: String?): ByteArray?
    private external fun nativeReadFile(fileId: ByteArray): ByteArray?
    private external fun nativeReadChunk(fileId: ByteArray, chunkIndex: Int): ByteArray?
    private external fun nativeDeleteFile(fileId: ByteArray): Int
    private external fun nativeRenameFile(fileId: ByteArray, name: String): Int
    private external fun nativeCompact(threshold: Int): Int
    private var copyProgress: ((Long, Long) -> Unit)? = null

    // Called synchronously by the native rewrite on the serialized worker.
    @Suppress("unused")
    private fun onCompactProgress(done: Long, total: Long) {
        copyProgress?.invoke(done, total)
    }

    private val cleanupQueue by lazy {
        context.getSharedPreferences("vault_cleanup", Context.MODE_PRIVATE)
    }
    private external fun nativeInterruptCopies(interrupt: Boolean)
    private external fun nativeSnapshot(path: String): Int
    private external fun nativeReady(): Boolean
    private external fun nativePending(): Boolean

    // JNI calls this synchronously inside the serialized native operation.
    @Suppress("unused")
    private fun checkpoint(path: String, digest: ByteArray, operation: Int): Int = try {
        VaultCheckpoint(context, path).update(digest, operation)
    } catch (_: Exception) {
        VAULT_ERR_STATE_MISMATCH
    }
    private external fun nativeGetEntryCount(): Int
    private external fun nativeListFiles(): Array<VaultFileEntry>?
    private external fun nativeChangePassword(oldPassphrase: ByteArray, newPassphrase: ByteArray): Int
    private external fun nativeSecureWipeFile(path: String): Boolean
    
    // Streaming import native methods
    private external fun nativeStreamingInit(): Int
    private external fun nativeStreamingComputeSourceHash(firstMb: ByteArray, lastMb: ByteArray?, fileSize: Long): ByteArray?
    private external fun nativeStreamingStart(sourceUri: String, sourceHash: ByteArray, name: String, mime: String?, type: Int, fileSize: Long): StreamingStartResult?
    private external fun nativeStreamingWriteChunk(importId: ByteArray, plaintext: ByteArray, chunkIndex: Int): Int
    private external fun nativeStreamingFinish(importId: ByteArray): ByteArray?
    private external fun nativeStreamingAbort(importId: ByteArray): Int
    private external fun nativeStreamingGetState(importId: ByteArray): StreamingImportState?
    private external fun nativeStreamingListPending(): Array<StreamingImportState>?
    private external fun nativeStreamingCleanupOld(maxAgeMs: Long): Int
    
    private var initialized = false
    private val sessionGeneration = AtomicLong()
    private var vaultMutationVersion = 0L
    private var openDurationMs = 0L
    
    // Track the currently open vault path for multi-vault support
    private var currentVaultPath: String? = null

    private fun markCommittedMutation(result: Int) {
        if (result == VAULT_OK || result == VAULT_ERR_RETIREMENT_PENDING) {
            vaultMutationVersion++
        }
    }

    private fun completeOpen(path: String, generation: Long): Result<Unit> {
        vaultMutationVersion++
        if (generation != sessionGeneration.get()) {
            nativeClose()
            currentVaultPath = null
            return Result.failure(VaultException("Vault session invalidated", VAULT_ERR_NOT_OPEN))
        }
        currentVaultPath = path
        cleanupStalePendingImportsAfterOpen()
        if (generation != sessionGeneration.get()) {
            nativeClose()
            currentVaultPath = null
            return Result.failure(VaultException("Vault session invalidated", VAULT_ERR_NOT_OPEN))
        }
        return Result.success(Unit)
    }
    
    /**
     * Initialize the vault engine
     * SECURITY: Sets adaptive KDF profile based on device RAM
     */
    @Synchronized
    fun initialize(): Result<Unit> {
        if (initialized) return Result.success(Unit)
        
        // SECURITY: Set adaptive KDF profile based on device RAM BEFORE init
        // This ensures proper memory settings even if init has issues
        configureKdfProfile()
        
        val result = nativeInit()
        if (result != VAULT_OK) {
            return Result.failure(VaultException("Failed to initialize vault engine", result))
        }
        
        initialized = true
        SecureLog.i("VaultEngine", "Vault engine initialized")
        return Result.success(Unit)
    }
    
    /**
     * Get device total RAM in megabytes
     */
    private data class MemoryProfileInput(
        val totalRamMb: Long,
        val availableRamMb: Long,
        val isLowRam: Boolean,
        val is64Bit: Boolean,
        val underPressure: Boolean
    )

    private fun getMemoryProfileInput(): MemoryProfileInput {
        return try {
            val activityManager = context.getSystemService(android.content.Context.ACTIVITY_SERVICE) as android.app.ActivityManager
            val memInfo = android.app.ActivityManager.MemoryInfo()
            activityManager.getMemoryInfo(memInfo)
            MemoryProfileInput(
                totalRamMb = memInfo.totalMem / (1024 * 1024),
                availableRamMb = memInfo.availMem / (1024 * 1024),
                isLowRam = activityManager.isLowRamDevice || memInfo.lowMemory,
                is64Bit = android.os.Process.is64Bit(),
                underPressure = memInfo.lowMemory
            )
        } catch (e: Exception) {
            MemoryProfileInput(0, 0, true, false, true)
        }
    }

    private fun configureKdfProfile(): MemoryProfileInput {
        val memory = getMemoryProfileInput()
        nativeSetKdfProfile(
            memory.totalRamMb,
            memory.availableRamMb,
            memory.isLowRam,
            memory.is64Bit
        )
        SecureLog.i("VaultEngine", "Selected KDF profile for ${memory.totalRamMb}MB RAM device")
        return memory
    }

    private fun cleanupStalePendingImportsAfterOpen() {
        val cleaned = nativeStreamingCleanupOld(24 * 60 * 60 * 1000L)
        if (cleaned > 0) {
            SecureLog.i("VaultEngine", "Cleaned up $cleaned stale pending imports")
        }
    }
    
    /**
     * Get the vault file path
     */
    @Synchronized
    fun getVaultPath(): String {
        val vaultDir = File(context.filesDir, "vault")
        if (!vaultDir.exists()) {
            vaultDir.mkdirs()
        }
        return File(vaultDir, "vault.dat").absolutePath
    }
    
    /**
     * Check if vault exists
     */
    @Synchronized
    fun vaultExists(): Boolean {
        return File(getVaultPath()).exists()
    }
    
    /**
     * Create a new vault
     * SECURITY: Passphrase bytes are zeroized after use
     */
    fun create(passphrase: ByteArray, profile: KdfProfile? = null) =
        createAtPath(getVaultPath(), passphrase, profile)

    /**
     * Open an existing vault (legacy single-vault mode)
     * SECURITY: Passphrase bytes are zeroized after use
     */
    fun open(passphrase: ByteArray) = openAtPath(getVaultPath(), passphrase)

    /**
     * Create a vault at a specific path (for multi-vault support)
     * SECURITY: Passphrase bytes are zeroized after use
     */
    @Synchronized
    fun createAtPath(path: String, passphrase: ByteArray, profile: KdfProfile? = null): Result<Unit> {
        configureKdfProfile()
        val auto = deviceProfile()
        val selected = profile ?: auto
        if (selected.bytes != auto.bytes) {
            return Result.failure(VaultException("Available memory changed. Please try again.", VAULT_ERR_IO))
        }
        val passBytes = passphrase.copyOf()
        return try {
            val result = nativeCreate(path, passBytes, selected.bytes, selected.passes)
            markCommittedMutation(result)
            if (result == VAULT_OK) {
                Result.success(Unit)
            } else {
                Result.failure(VaultException.fromCode(result))
            }
        } finally {
            secureZeroize(passBytes)
        }
    }

    /**
     * Open a vault at a specific path (for multi-vault support)
     * SECURITY: Passphrase bytes are zeroized after use
     */
    fun openAtPath(path: String, passphrase: ByteArray): Result<Unit> {
        val generation = sessionGeneration.get()
        val passBytes = passphrase.copyOf()
        return synchronized(this) {
            try {
                if (generation != sessionGeneration.get()) {
                    return@synchronized Result.failure(
                        VaultException("Vault session invalidated", VAULT_ERR_NOT_OPEN)
                    )
                }
                val start = SystemClock.elapsedRealtime()
                val result = nativeOpen(path, passBytes)
                openDurationMs = if (result == VAULT_OK) SystemClock.elapsedRealtime() - start else 0L
                if (result == VAULT_OK) completeOpen(path, generation)
                else Result.failure(VaultException.fromCode(result))
            } finally {
                secureZeroize(passBytes)
            }
        }
    }
    
    /**
     * Close the vault
     */
    // Signal before the bridge waits for the same mutex as an active copy.
    fun interruptCopies() = nativeInterruptCopies(true)

    fun close() {
        sessionGeneration.incrementAndGet()
        nativeInterruptCopies(true)
        synchronized(this) {
            try {
                nativeStreamingCleanupOld(0)
            } finally {
                nativeClose()
                currentVaultPath = null
                nativeInterruptCopies(false)
            }
        }
    }
    
    /**
     * Get the currently open vault path (null if no vault is open)
     */
    @Synchronized
    fun getCurrentVaultPath(): String? = currentVaultPath
    
    /**
     * Check if vault is open
     */
    @Synchronized
    fun isOpen(): Boolean {
        return nativeIsOpen()
    }

    private fun deviceProfile() = KdfProfile(checkNotNull(nativeGetKdfInfo())[4].toInt(), 3)

    @Synchronized
    fun creationPlan(): KdfPlan {
        initialize().getOrThrow()
        check(!nativeIsOpen()) { "Close the current vault before creating another one." }
        val memory = configureKdfProfile()
        val auto = deviceProfile()
        if (memory.isLowRam) return KdfPlan(auto)
        val start = SystemClock.elapsedRealtime()
        val status = nativeMeasureKdf()
        if (status != VAULT_OK) throw VaultException.fromCode(status)
        return KdfPlan.recommend(auto, auto.bytes, SystemClock.elapsedRealtime() - start)
    }

    @Synchronized
    fun unlockSession(path: String): UnlockSession? {
        val generation = sessionGeneration.get()
        if (currentVaultPath != path || !nativeIsOpen()) return null
        return UnlockSession(path, generation, vaultMutationVersion)
    }

    @Synchronized
    fun upgradePlan(session: UnlockSession): KdfPlan? {
        if (unlockSession(session.path) != session || !nativeReady() ||
            nativeStreamingListPending()?.isNotEmpty() == true) return null
        val memory = configureKdfProfile()
        if (memory.underPressure) return null
        val info = nativeGetKdfInfo() ?: return null
        val current = KdfProfile(info[0].toInt(), info[1].toInt())
        // A low-RAM device keeps its 64 MiB ceiling and receives no automatic
        // suggestion. More passes at that tier remain available by request.
        if (memory.isLowRam) return KdfPlan(current)
        return KdfPlan.recommend(current, info[4].toInt(), openDurationMs)
    }

    @Synchronized
    fun manualChoices(session: UnlockSession): Pair<KdfPlan, List<KdfProfile>> {
        val plan = upgradePlan(session)
            ?: error("Cannot upgrade now. Check available memory and finish any pending imports.")
        return plan to plan.choices(deviceProfile().bytes)
    }

    @Synchronized
    fun upgradeKdf(session: UnlockSession, password: ByteArray, target: KdfProfile): Result<Unit> {
        if (unlockSession(session.path) != session || !nativeReady() ||
            nativeStreamingListPending()?.isNotEmpty() == true) {
            return Result.failure(VaultException.fromCode(VAULT_ERR_STATE_MISMATCH))
        }
        if (configureKdfProfile().underPressure || target.bytes > deviceProfile().bytes) {
            return Result.failure(VaultException("Not enough available memory to upgrade.", VAULT_ERR_IO))
        }
        val copy = password.copyOf()
        return try {
            val status = nativeUpgradeKdf(copy, target.bytes, target.passes)
            markCommittedMutation(status)
            if (status == VAULT_OK) Result.success(Unit)
            else Result.failure(VaultException.fromCode(status))
        } finally {
            secureZeroize(copy)
        }
    }

    @Synchronized
    fun getKdfInfo(): Map<String, Any> {
        val values = nativeGetKdfInfo() ?: longArrayOf(0, 0, 0, 0)
        return mapOf(
            "memoryMiB" to values[0] / (1024 * 1024),
            "opslimit" to values[1],
            "parallelism" to 1L,
            "storedParallelism" to values[2],
            "storedProfile" to (values[3] == 1L)
        )
    }

    @Synchronized
    fun inspectVaultKdfInfo(path: String): Result<Map<String, Any>> {
        configureKdfProfile()
        val values = nativeInspectKdfInfo(path)
            ?: return Result.failure(
                VaultException("Vault header is invalid or corrupted", VAULT_ERR_CORRUPTED)
            )
        if (values.size < 7) {
            return Result.failure(
                VaultException("Vault KDF metadata is incomplete", VAULT_ERR_CORRUPTED)
            )
        }

        val importedMemoryMiB = values[0] / (1024 * 1024)
        val deviceMemoryMiB = values[3] / (1024 * 1024)
        return Result.success(mapOf(
            "kdfMemoryMiB" to importedMemoryMiB,
            "kdfOpslimit" to values[1],
            "kdfParallelism" to values[2],
            "deviceKdfMemoryMiB" to deviceMemoryMiB,
            "deviceKdfOpslimit" to values[4],
            "deviceKdfParallelism" to values[5],
            "verified" to false,
            "retirementPending" to (values[6] != 0L),
            "kdfExceedsDevice" to
                (importedMemoryMiB > deviceMemoryMiB || values[1] > values[4])
        ))
    }

    @Synchronized
    fun beginVaultExport(path: String): Result<LongArray> {
        val source = File(path)
        if (!source.isFile || currentVaultPath != path || !nativeReady()) {
            return Result.failure(VaultException.fromCode(VAULT_ERR_STATE_MISMATCH))
        }
        return Result.success(
            longArrayOf(vaultMutationVersion, source.length(), source.lastModified(), sessionGeneration.get())
        )
    }

    @Synchronized
    fun isVaultExportCurrent(path: String, token: LongArray): Boolean {
        if (token.size != 4 || token[3] != sessionGeneration.get()) return false
        val source = File(path)
        return currentVaultPath == path && source.isFile && nativeReady() &&
            token[0] == vaultMutationVersion && token[1] == source.length() &&
            token[2] == source.lastModified()
    }

    @Synchronized
    fun cleanSnapshot(path: String, token: LongArray, destination: File) {
        if (!isVaultExportCurrent(path, token)) throw VaultException.fromCode(VAULT_ERR_STATE_MISMATCH)
        val result = nativeSnapshot(destination.absolutePath)
        if (result != VAULT_OK) throw VaultException.fromCode(result)
        if (!isVaultExportCurrent(path, token)) throw VaultException.fromCode(VAULT_ERR_STATE_MISMATCH)
    }

    private fun unavailable(): VaultException = VaultException.fromCode(
        if (nativePending()) VAULT_ERR_RETIREMENT_PENDING else VAULT_ERR_STATE_MISMATCH
    )

    /**
     * Import a file into the vault
     */
    @Synchronized
    fun importFile(data: ByteArray, type: Int, name: String, mime: String? = null): Result<ByteArray> {
        if (!nativeReady()) return Result.failure(unavailable())
        val fileId = nativeImportFile(data, type, name, mime)
        if (nativePending()) {
            markCommittedMutation(VAULT_ERR_RETIREMENT_PENDING)
            return Result.failure(unavailable())
        }
        return if (fileId != null) {
            vaultMutationVersion++
            Result.success(fileId)
        } else {
            Result.failure(VaultException("Failed to import file", VAULT_ERR_IO))
        }
    }
    
    /**
     * Read a file from the vault
     */
    @Synchronized
    fun readFile(fileId: ByteArray): Result<ByteArray> {
        val data = nativeReadFile(fileId)
        return if (data != null) {
            Result.success(data)
        } else {
            Result.failure(VaultException("Failed to read file", VAULT_ERR_NOT_FOUND))
        }
    }
    
    /**
     * Read a video chunk from the vault
     */
    @Synchronized
    fun readChunk(fileId: ByteArray, chunkIndex: Int): Result<ByteArray> {
        val data = nativeReadChunk(fileId, chunkIndex)
        return if (data != null) {
            Result.success(data)
        } else {
            Result.failure(VaultException("Failed to read chunk", VAULT_ERR_NOT_FOUND))
        }
    }
    
    /**
     * Delete a file from the vault
     */
    @Synchronized
    fun deleteFile(fileId: ByteArray): Result<Unit> {
        if (fileId.size != 16) return Result.failure(VaultException.fromCode(VAULT_ERR_INVALID_PARAM))
        if (!nativeReady()) return Result.failure(unavailable())
        val result = nativeDeleteFile(fileId)
        markCommittedMutation(result)
        return if (result == VAULT_OK) {
            Result.success(Unit)
        } else {
            Result.failure(VaultException.fromCode(result))
        }
    }

    /**
     * Rename a file in the vault
     */
    @Synchronized
    fun renameFile(fileId: ByteArray, name: String): Result<Unit> {
        if (!nativeReady()) return Result.failure(unavailable())
        val result = nativeRenameFile(fileId, name)
        markCommittedMutation(result)
        return if (result == VAULT_OK) {
            Result.success(Unit)
        } else {
            Result.failure(VaultException.fromCode(result))
        }
    }
    
    // Only the private file basename and whether a manual rewrite is owed
    // are persisted. Write intent before the commit so a lock cannot lose it.
    @Synchronized
    fun deleteSelection(session: UnlockSession, ids: ByteArray): Result<Boolean> {
        if (ids.isEmpty() || ids.size % 16 != 0 || unlockSession(session.path) != session ||
            !nativeReady()) return Result.failure(unavailable())
        val key = File(session.path).name
        val queued = cleanupQueue.contains(key)
        if (!queued && !cleanupQueue.edit().putBoolean(key, false).commit()) {
            return Result.failure(VaultException("Cannot schedule storage cleanup.", VAULT_ERR_IO))
        }
        val result = nativeDeleteFile(ids)
        markCommittedMutation(result)
        if (result == VAULT_OK || result == VAULT_ERR_RETIREMENT_PENDING) {
            return Result.success(result == VAULT_OK)
        }
        if (!queued) cleanupQueue.edit().remove(key).commit()
        return Result.failure(VaultException.fromCode(result))
    }

    @Synchronized
    fun compact(
        session: UnlockSession, threshold: Int, manual: Boolean,
        progress: (Long, Long) -> Unit
    ): Result<String> {
        if (threshold !in 1..100) return Result.failure(VaultException.fromCode(VAULT_ERR_INVALID_PARAM))
        if (unlockSession(session.path) != session) return Result.failure(unavailable())
        val key = File(session.path).name
        if (!manual && !cleanupQueue.contains(key)) return Result.success("idle")
        if (!nativeReady()) return Result.failure(unavailable())
        if (nativeStreamingListPending()?.isNotEmpty() == true) {
            return Result.failure(VaultException("Finish or cancel the pending import first.", VAULT_ERR_IO))
        }
        if (manual && !cleanupQueue.edit().putBoolean(key, true).commit()) {
            return Result.failure(VaultException("Cannot schedule storage cleanup.", VAULT_ERR_IO))
        }
        val force = manual || cleanupQueue.getBoolean(key, false)
        copyProgress = progress
        val result = try {
            nativeCompact(if (force) 0 else threshold)
        } finally {
            copyProgress = null
        }
        // Below threshold: retain the marker, e.g. if the user changes the setting.
        if (result == 1) return Result.success("below")
        markCommittedMutation(result)
        if (result == VAULT_ERR_RETIREMENT_PENDING) {
            // The compacted copy already replaced the vault; only checkpoint sealing remains.
            cleanupQueue.edit().remove(key).commit()
        }
        if (result != VAULT_OK) return Result.failure(VaultException.fromCode(result))
        cleanupQueue.edit().remove(key).commit()
        return Result.success("cleaned")
    }

    /**
     * Get number of entries in vault
     */
    @Synchronized
    fun getEntryCount(): Int {
        return nativeGetEntryCount()
    }
    
    /**
     * List all files in vault
     */
    @Synchronized
    fun listFiles(): Result<List<VaultFileEntry>> {
        val entries = nativeListFiles()
        return if (entries != null) {
            Result.success(entries.toList())
        } else {
            Result.failure(VaultException("Failed to list files", VAULT_ERR_NOT_OPEN))
        }
    }

    /**
     * Verify password without changing vault state
     * An open vault is verified in place; a closed vault is opened temporarily.
     * Uses the currently tracked vault path for multi-vault support
     * SECURITY: Password bytes are zeroized after use
     */
    @Synchronized
    fun verifyPassword(password: ByteArray): Result<Boolean> {

        if (!nativeIsOpen() || currentVaultPath == null)
            return Result.failure(VaultException.fromCode(VAULT_ERR_NOT_OPEN))
        val passBytes = password.copyOf()
        return try {
            when (val code = nativeVerifyPassword(passBytes)) {
                VAULT_OK -> Result.success(true)
                VAULT_ERR_AUTH_FAIL -> Result.success(false)
                else -> Result.failure(VaultException.fromCode(code))
            }
        } finally {
            secureZeroize(passBytes)
        }
    }

    /**
     * Change vault password
     * Verify the old password and rewrap the existing file keys with a fresh master key.
     * SECURITY: Password bytes are zeroized after use
     */
    @Synchronized
    fun changePassword(currentPassword: ByteArray, newPassword: ByteArray): Result<Unit> {
        if (!nativeIsOpen()) {
            SecureLog.e("VaultEngine", "changePassword: Vault not open")
            return Result.failure(VaultException.fromCode(VAULT_ERR_NOT_OPEN))
        }
        
        if (!nativeReady()) return Result.failure(unavailable())
        if (nativeStreamingListPending()?.isNotEmpty() == true) {
            return Result.failure(VaultException("Finish or cancel the import before changing password", VAULT_ERR_IO))
        }
        val currentBytes = currentPassword.copyOf()
        val newBytes = newPassword.copyOf()
        
        return try {
            SecureLog.i("VaultEngine", "changePassword: Processing...")
            val result = nativeChangePassword(currentBytes, newBytes)
            markCommittedMutation(result)
            SecureLog.i("VaultEngine", "changePassword: Complete")
            if (result == VAULT_OK) Result.success(Unit)
            else Result.failure(VaultException.fromCode(result))
        } finally {
            secureZeroize(currentBytes)
            secureZeroize(newBytes)
        }
    }
    
    /**
     * Securely wipe a file by overwriting with random data before deletion
     * SECURITY: Prevents forensic recovery of temp files
     * @param path Path to file to wipe
     * @return true if successful
     */
    fun secureWipeFile(path: String): Boolean {
        return try {
            val result = nativeSecureWipeFile(path)
            if (result) {
                // Delete file after wiping
                java.io.File(path).delete()
            }
            result
        } catch (e: Exception) {
            SecureLog.e("VaultEngine", "secureWipeFile failed")
            // Fallback: at least delete the file
            try {
                java.io.File(path).delete()
            } catch (_: Exception) {}
            false
        }
    }
    
    // ========================================================================
    // Streaming Import API (for large files up to 50GB)
    // ========================================================================
    
    /**
     * Initialize streaming import subsystem
     * Called automatically when needed
     */
    @Synchronized
    fun streamingInit(): Result<Unit> {
        val result = nativeStreamingInit()
        return if (result == StreamingConstants.OK) {
            Result.success(Unit)
        } else {
            Result.failure(VaultException("Failed to init streaming", result))
        }
    }
    
    /**
     * Compute source file hash for resume verification
     * Hash = SHA256(first 1MB || last 1MB || file_size)
     */
    @Synchronized
    fun streamingComputeSourceHash(firstMb: ByteArray, lastMb: ByteArray?, fileSize: Long): ByteArray? {
        return nativeStreamingComputeSourceHash(firstMb, lastMb, fileSize)
    }
    
    /**
     * Start a new streaming import or resume an existing one
     * @return StreamingStartResult with importId and resumeFromChunk
     */
    @Synchronized
    fun streamingStart(
        sourceUri: String,
        sourceHash: ByteArray,
        name: String,
        mime: String?,
        type: Int,
        fileSize: Long
    ): Result<StreamingStartResult> {
        if (!nativeReady()) return Result.failure(unavailable())
        val result = nativeStreamingStart(sourceUri, sourceHash, name, mime, type, fileSize)
        return if (result != null) {
            Result.success(result)
        } else {
            Result.failure(VaultException("Failed to start streaming import", StreamingConstants.ERR_IO))
        }
    }
    
    /**
     * Write a single chunk of data
     * SECURITY: plaintext is zeroized after encryption
     */
    @Synchronized
    fun streamingWriteChunk(importId: ByteArray, plaintext: ByteArray, chunkIndex: Int): Result<Unit> {
        if (!nativeReady()) return Result.failure(unavailable())
        val result = nativeStreamingWriteChunk(importId, plaintext, chunkIndex)
        return if (result == StreamingConstants.OK) {
            Result.success(Unit)
        } else {
            Result.failure(VaultException("Failed to write chunk", result))
        }
    }
    
    /**
     * Finalize streaming import
     * @return fileId of the imported file
     */
    @Synchronized
    fun streamingFinish(importId: ByteArray): Result<ByteArray> {
        if (!nativeReady()) return Result.failure(unavailable())
        val fileId = nativeStreamingFinish(importId)
        if (nativePending()) {
            markCommittedMutation(VAULT_ERR_RETIREMENT_PENDING)
            return Result.failure(unavailable())
        }
        return if (fileId != null) {
            vaultMutationVersion++
            Result.success(fileId)
        } else {
            Result.failure(VaultException("Failed to finish streaming import", StreamingConstants.ERR_IO))
        }
    }
    
    /**
     * Abort streaming import and cleanup
     */
    @Synchronized
    fun streamingAbort(importId: ByteArray): Result<Unit> {
        val result = nativeStreamingAbort(importId)
        return if (result == StreamingConstants.OK) {
            Result.success(Unit)
        } else {
            Result.failure(VaultException("Failed to abort streaming import", result))
        }
    }
    
    /**
     * Get state of a specific import
     */
    @Synchronized
    fun streamingGetState(importId: ByteArray): StreamingImportState? {
        return nativeStreamingGetState(importId)
    }
    
    /**
     * List all pending imports
     */
    @Synchronized
    fun streamingListPending(): List<StreamingImportState> {
        return nativeStreamingListPending()?.toList() ?: emptyList()
    }
    
    /**
     * Cleanup old/stale pending imports
     * SECURITY: Securely wipes chunk files before deletion
     * @param maxAgeMs Maximum age in milliseconds (0 = cleanup all)
     * @return Number of imports cleaned up
     */
    @Synchronized
    fun streamingCleanupOld(maxAgeMs: Long = 0): Int {
        return nativeStreamingCleanupOld(maxAgeMs)
    }
}

/**
 * Exception for vault operations
 */
class VaultException(message: String, val errorCode: Int) : Exception(message) {
    companion object {
        fun fromCode(code: Int): VaultException {
            val message = when (code) {
                VaultEngine.VAULT_ERR_INVALID_PARAM -> "Invalid parameter"
                VaultEngine.VAULT_ERR_MEMORY -> "Memory allocation failed"
                VaultEngine.VAULT_ERR_IO -> "I/O error"
                VaultEngine.VAULT_ERR_CRYPTO -> "Cryptographic error"
                VaultEngine.VAULT_ERR_AUTH_FAIL -> "Authentication failed"
                VaultEngine.VAULT_ERR_CORRUPTED -> "Vault corrupted"
                VaultEngine.VAULT_ERR_NOT_FOUND -> "Not found"
                VaultEngine.VAULT_ERR_ALREADY_EXISTS -> "Already exists"
                VaultEngine.VAULT_ERR_NOT_OPEN -> "Vault not open"
                VaultEngine.VAULT_ERR_WEAK_PASSPHRASE -> "Choose a longer or less predictable passphrase"
                VaultEngine.VAULT_ERR_RETIREMENT_PENDING -> "Saved. Close and reopen the vault to finish cleanup."
                VaultEngine.VAULT_ERR_STATE_MISMATCH -> "Vault state could not be verified. Reopen it or import a trusted backup as a separate vault."
                VaultEngine.VAULT_ERR_NO_SPACE -> "Not enough free space for a verified vault update."
                else -> "Unknown error"
            }
            return VaultException(message, code)
        }
    }
    
    fun isAuthError(): Boolean = errorCode == VaultEngine.VAULT_ERR_AUTH_FAIL
    fun isCorrupted(): Boolean = errorCode == VaultEngine.VAULT_ERR_CORRUPTED
}

/**
 * Data class for vault file entry
 */
data class VaultFileEntry(
    val fileId: ByteArray,
    val name: String,
    val type: Int,
    val size: Long,
    val createdAt: Long,
    val mimeType: String?,
    val chunkCount: Int = 0
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as VaultFileEntry
        return fileId.contentEquals(other.fileId)
    }
    
    override fun hashCode(): Int = fileId.contentHashCode()
}
