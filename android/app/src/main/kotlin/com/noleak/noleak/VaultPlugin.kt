package com.noleak.noleak

import android.app.Activity
import android.app.KeyguardManager
import android.content.ContentResolver
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.view.Surface
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.documentfile.provider.DocumentFile
import com.noleak.noleak.audio.AudioOpenResult
import com.noleak.noleak.audio.AudioPlayerManager
import com.noleak.noleak.security.SecureKeyManager
import com.noleak.noleak.security.SecurityManager
import com.noleak.noleak.security.PlaintextScanner
import com.noleak.noleak.vault.LocalDocument
import com.noleak.noleak.vault.LocalPicker
import com.noleak.noleak.vault.SafFileHandler
import com.noleak.noleak.vault.StreamingImportHandler
import com.noleak.noleak.vault.VaultBridge
import com.noleak.noleak.vault.KdfProfile
import com.noleak.noleak.vault.KdfPrompt
import com.noleak.noleak.vault.UnlockSession
import com.noleak.noleak.vault.VaultEngine
import com.noleak.noleak.vault.VaultException
import com.noleak.noleak.vault.VaultRegistry
import com.noleak.noleak.video.VideoOpenResult
import com.noleak.noleak.video.VideoPlayerManager
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry
import io.flutter.view.TextureRegistry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import kotlin.math.sqrt
import com.noleak.noleak.security.SecureLog
import com.noleak.noleak.security.PasswordRateLimiter
import java.security.SecureRandom
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * VaultPlugin - Flutter MethodChannel handler for vault operations
 * 
 * This plugin bridges Flutter/Dart code with native Android vault operations.
 * It handles all communication between the Flutter UI and the native vault engine.
 * 
 * FEATURES:
 * - Vault creation, opening, and closing
 * - File import (small files and streaming for large files up to 50GB)
 * - File export with secure temp file handling
 * - Video and audio playback from encrypted vault
 * - Biometric authentication integration
 * - Multi-vault management
 * - Security window flags (FLAG_SECURE)
 * 
 * SECURITY:
 * - Tracks file picker state to prevent vault auto-lock during selection
 * - Uses streaming import for large files to prevent OOM
 * - Implements password rate limiting to prevent brute-force
 * - Securely wipes temp files after export
 * - All sensitive data is zeroized after use
 */
class VaultPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware,
    PluginRegistry.ActivityResultListener {
    
    companion object {
        private const val CHANNEL_NAME = "com.noleak.vault"
        private const val PICK_FILE_REQUEST = 1001
        private const val EXPORT_VAULT_REQUEST = 1002
        private const val IMPORT_VAULT_REQUEST = 1003
        private const val PICK_FOLDER_REQUEST = 1004
        private const val EXPORT_FILE_REQUEST = 1005
        private const val IMPORT_VAULT_WITH_TITLE_REQUEST = 1006
        private const val IMPORT_VAULT_FILE_REQUEST = 1007
        private const val PICK_VAULT_FILE_REQUEST = 1008
        private const val CONFIRM_CREDENTIAL_DELETE_REQUEST = 1009
        private const val MAX_PASSPHRASE_BYTES = 1024
        private const val VAULT_IMPORT_RESERVE_BYTES = 256L * 1024 * 1024
        private const val VAULT_PROVIDER_IDLE_TIMEOUT_MS = 30_000
        private const val MAX_PDF_PREVIEW_SIDE = 8192
        private const val MAX_PDF_PREVIEW_PIXELS = 4L * 1024 * 1024
        private const val MAX_PDF_PREVIEW_BYTES = 16 * 1024 * 1024 + 64 * 1024
        private val vaultImportMutex = Mutex()
        
        @Volatile
        private var instance: VaultPlugin? = null
        
        fun getInstance(): VaultPlugin? = instance
    }
    
    private lateinit var channel: MethodChannel
    private var activity: Activity? = null
    private data class PendingPicker(
        val code: Int,
        val kind: LocalPicker,
        val result: MethodChannel.Result,
        val cancelled: Any?,
        val onSelected: suspend (LocalDocument) -> Any?
    )
    private var pendingPicker: PendingPicker? = null
    private var pendingCredentialDelete: CompletableDeferred<Boolean>? = null
    private data class VaultExport(val path: String, val token: LongArray)
    private var pendingExport: VaultExport? = null

    private lateinit var vaultBridge: VaultBridge
    private lateinit var vaultRegistry: VaultRegistry
    private lateinit var securityManager: SecurityManager
    private lateinit var secureKeyManager: SecureKeyManager
    private lateinit var safFileHandler: SafFileHandler
    private lateinit var streamingImportHandler: StreamingImportHandler
    private lateinit var videoPlayerManager: VideoPlayerManager
    private lateinit var audioPlayerManager: AudioPlayerManager
    private lateinit var passwordRateLimiter: PasswordRateLimiter
    private var textureRegistry: TextureRegistry? = null
    private var importProgressChannel: EventChannel? = null
    private var importProgressSink: EventChannel.EventSink? = null
    private var transferProgressChannel: EventChannel? = null
    private var transferProgressSink: EventChannel.EventSink? = null
    private lateinit var engine: VaultEngine
    private lateinit var kdfPrompt: KdfPrompt
    private var pendingUnlock: UnlockSession? = null
    private data class ApprovedKdf(
        val session: UnlockSession, val profile: KdfProfile,
        val id: String = java.util.UUID.randomUUID().toString(),
        val expires: Long = android.os.SystemClock.elapsedRealtime() + 15_000L
    )
    private var approvedKdf: ApprovedKdf? = null
    private val importIdRandom = SecureRandom()
    private val videoTextures = ConcurrentHashMap<Int, TextureRegistry.SurfaceTextureEntry>()
    private val videoSurfaces = ConcurrentHashMap<Int, Surface>()
    
    // SECURITY: Track if we're waiting for file picker result
    // Used by MainActivity to NOT close vault during file picker
    @Volatile
    var isAwaitingActivityResult: Boolean = false
        private set
    
    private val scope = CoroutineScope(Dispatchers.Main)

    private data class FolderImportTarget(
        val document: LocalDocument,
        val validation: SafFileHandler.FileValidationResult.Valid,
        val folder: String
    )

    private fun passwordBytes(
        call: MethodCall,
        key: String,
        result: MethodChannel.Result,
        newCredential: Boolean = false
    ): ByteArray? {
        val password = call.argument<ByteArray>(key)
        if (password == null || password.isEmpty() || password.size > MAX_PASSPHRASE_BYTES) {
            VaultEngine.secureZeroize(password)
            result.error(
                "INVALID_ARGUMENT",
                "$key must be 1-$MAX_PASSPHRASE_BYTES UTF-8 bytes",
                null
            )
            return null
        }
        if (newCredential) {
            val rating = VaultEngine.newPassphraseRating(password)
            if (rating < 2) {
                VaultEngine.secureZeroize(password)
                val message = if (rating == 1) "Too predictable. Use several unrelated words."
                    else "Use 12+ characters with a digit and a symbol like ! or #."
                result.error("INVALID_ARGUMENT", message, null)
                return null
            }
        }
        return password
    }

    private fun secondsCeil(milliseconds: Long): Long =
        (milliseconds.coerceAtLeast(0L) + 999L) / 1000L

    private fun launchPasswordCheck(
        result: MethodChannel.Result,
        vararg passwords: ByteArray,
        path: String? = null,
        registryId: String? = null,
        action: suspend (String) -> Unit
    ) {
        scope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            try {
                val accepted = passwordRateLimiter.tryAttempt {
                    pendingUnlock = null
                    approvedKdf = null
                    // Creation also uses the single native session, but has no existing vault.
                    if (path == null) {
                        action("")
                        return@tryAttempt
                    }
                    val id = File(path).name
                    if (!withContext(Dispatchers.IO) { passwordRateLimiter.carryOver(id, registryId) }) {
                        result.error("STORAGE_ERROR", "Could not save authentication state", null)
                    } else if (!rejectRateLimited(id, result)) {
                        action(id)
                    }
                }
                if (!accepted) {
                    result.error("RATE_LIMITED", "Another password check is in progress", null)
                }
            } finally {
                passwords.forEach { VaultEngine.secureZeroize(it) }
            }
        }
    }

    private fun rejectRateLimited(vaultId: String?, result: MethodChannel.Result): Boolean {
        val waitMs = if (passwordRateLimiter.isLockedOut(vaultId)) {
            passwordRateLimiter.getRemainingLockoutMs(vaultId)
        } else {
            passwordRateLimiter.getBackoffMs(vaultId)
        }
        if (waitMs <= 0L) return false
        val seconds = secondsCeil(waitMs)
        result.error(
            "RATE_LIMITED",
            "Too many attempts. Try again in ${seconds}s",
            mapOf("remainingSeconds" to seconds)
        )
        return true
    }

    private suspend fun reportAuthFailure(vaultId: String?, result: MethodChannel.Result) {
        val remaining = withContext(Dispatchers.IO) {
            passwordRateLimiter.recordFailure(vaultId)
        }
        if (remaining == null) {
            result.error("STORAGE_ERROR", "Could not save authentication state", null)
            return
        }
        if (remaining == -1) {
            val seconds = secondsCeil(passwordRateLimiter.getRemainingLockoutMs(vaultId))
            result.error(
                "RATE_LIMITED",
                "Too many attempts. Try again in ${seconds}s",
                mapOf("remainingSeconds" to seconds)
            )
        } else {
            result.error(
                "AUTH_FAILED",
                "Incorrect password",
                mapOf("remainingAttempts" to remaining)
            )
        }
    }

    private fun reportVaultFailure(
        error: Throwable,
        result: MethodChannel.Result,
        defaultCode: String
    ) {
        when {
            error is VaultException &&
                error.errorCode == VaultEngine.VAULT_ERR_RETIREMENT_PENDING ->
                result.error(
                    "VAULT_CLEANUP_PENDING",
                    "The change was saved, but the previous vault root still needs cleanup. Close and reopen the vault before exporting.",
                    null
                )
            error is VaultException && error.errorCode == VaultEngine.VAULT_ERR_MEMORY &&
                (defaultCode == "CREATE_FAILED" || defaultCode == "UPGRADE_FAILED") ->
                result.error("KDF_MEMORY_REQUIRED", "Not enough memory for the selected profile. Free memory and try again.", null)
            error is VaultException && error.errorCode == VaultEngine.VAULT_ERR_MEMORY ->
                result.error(
                    "KDF_MEMORY_REQUIRED",
                    "Not enough memory for this vault's stored Argon2id profile",
                    mapOf("requiredByStoredProfile" to true)
                )
            error is VaultException && error.errorCode == VaultEngine.VAULT_ERR_STATE_MISMATCH ->
                result.error("VAULT_UNVERIFIED", error.message, null)
            error is VaultException && error.errorCode == VaultEngine.VAULT_ERR_NO_SPACE ->
                result.error("NO_SPACE", error.message, null)
            error is VaultException && error.isCorrupted() ->
                result.error("CORRUPTED", "Vault file is corrupted", null)
            else -> result.error(defaultCode, error.message ?: "Vault operation failed", null)
        }
    }
    
    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        instance = this
        channel = MethodChannel(binding.binaryMessenger, CHANNEL_NAME)
        channel.setMethodCallHandler(this)
        
        val context = binding.applicationContext
        vaultBridge = VaultBridge.getInstance(context)
        engine = VaultEngine.getInstance(context)
        kdfPrompt = KdfPrompt(context)
        vaultRegistry = VaultRegistry.getInstance(context)
        securityManager = SecurityManager.getInstance(context)
        secureKeyManager = SecureKeyManager(context)
        safFileHandler = SafFileHandler(context)
        scope.launch(Dispatchers.IO) {
            releaseLegacyFolderGrants(context.contentResolver)
        }
        cleanupStalePlaintextCache(context.cacheDir)
        cleanupStaleEncryptedVaultTemps(
            context.cacheDir,
            File(context.filesDir, "vault")
        )
        streamingImportHandler = StreamingImportHandler(context)
        videoPlayerManager = VideoPlayerManager.getInstance(vaultBridge)
        audioPlayerManager = AudioPlayerManager.getInstance(vaultBridge)
        passwordRateLimiter = PasswordRateLimiter.getInstance(context)
        textureRegistry = binding.textureRegistry
        
        // Set up EventChannel for import progress
        importProgressChannel = EventChannel(binding.binaryMessenger, "com.noleak.vault/import_progress")
        importProgressChannel?.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                importProgressSink = events
            }
            override fun onCancel(arguments: Any?) {
                importProgressSink = null
            }
        })

        transferProgressChannel = EventChannel(binding.binaryMessenger, "com.noleak.vault/transfer_progress")
        transferProgressChannel?.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                transferProgressSink = events
            }
            override fun onCancel(arguments: Any?) {
                transferProgressSink = null
            }
        })
        
        // Initialize vault engine
        scope.launch {
            vaultBridge.initialize()
        }
    }
    
    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }
    
    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        binding.addActivityResultListener(this)
    }
    
    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }
    
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
        binding.addActivityResultListener(this)
    }
    
    override fun onDetachedFromActivity() {
        pendingCredentialDelete?.complete(false)
        pendingCredentialDelete = null
        activity = null
    }
    
    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> handleCheckEnvironment(result)
            "vaultExists" -> handleVaultExists(result)
            "isVaultOpen" -> handleIsVaultOpen(result)
            "getKdfInfo" -> result.success(vaultBridge.getKdfInfo())
            "newPassphraseRating" -> {
                val bytes = passwordBytes(call, "password", result) ?: return
                try {
                    result.success(VaultEngine.newPassphraseRating(bytes))
                } finally {
                    VaultEngine.secureZeroize(bytes)
                }
            }
            "createVault" -> handleCreateVault(call, result)
            "openVault" -> handleOpenVault(call, result)
            "closeVault" -> handleCloseVault(result)
            "enableWakelock" -> handleEnableWakelock(result)
            "disableWakelock" -> handleDisableWakelock(result)
            "pickFile" -> handlePickFile(result)
            "pickFolder" -> handlePickFolder(result)
            "importFile" -> handleImportFile(call, result)
            "importFolder" -> scope.launch { handleImportFolder(call, result) }
            "importBytes" -> handleImportBytes(call, result)
            "importFileStreaming" -> handleImportFileStreaming(call, result)
            "listPendingImports" -> handleListPendingImports(result)
            "abortImport" -> handleAbortImport(call, result)
            "readFile" -> handleReadFile(call, result)
            "readTextPreview" -> handleReadTextPreview(call, result)
            "renderPdfPage" -> handleRenderPdfPage(call, result)
            "deleteFile" -> handleDeleteFile(call, result)
            "deleteSelection", "compactVault" -> handleVaultStorage(call, result)
            "renameFile" -> handleRenameFile(call, result)
            "copyFile" -> handleCopyFile(call, result)
            "exportFile" -> handleExportFile(call, result)
            "getEntryCount" -> handleGetEntryCount(result)
            "listFiles" -> handleListFiles(result)
            "authenticateBiometric" -> handleAuthenticateBiometric(result)
            "authenticateVaultUnlock" -> handleAuthenticateBiometric(result, forUnlock = true)
            "chooseVaultKdf" -> chooseVaultKdf(result)
            "upgradeVaultKdf" -> handleUpgradeVaultKdf(call, result)
            // Video methods
            "openVideo" -> handleOpenVideo(call, result)
            "playVideo" -> handlePlayVideo(call, result)
            "pauseVideo" -> handlePauseVideo(call, result)
            "seekVideo" -> handleSeekVideo(call, result)
            "getVideoPosition" -> handleGetVideoPosition(call, result)
            "getVideoDuration" -> handleGetVideoDuration(call, result)
            "isVideoPlaying" -> handleIsVideoPlaying(call, result)
            "closeVideo" -> handleCloseVideo(call, result)
            // Audio methods
            "openAudio" -> handleOpenAudio(call, result)
            "playAudio" -> handlePlayAudio(call, result)
            "pauseAudio" -> handlePauseAudio(call, result)
            "seekAudio" -> handleSeekAudio(call, result)
            "getAudioPosition" -> handleGetAudioPosition(call, result)
            "getAudioDuration" -> handleGetAudioDuration(call, result)
            "isAudioPlaying" -> handleIsAudioPlaying(call, result)
            "closeAudio" -> handleCloseAudio(call, result)
            // Security methods
            "enableSecureWindow" -> handleEnableSecureWindow(result)
            "disableSecureWindow" -> handleDisableSecureWindow(result)
            "scanForPlaintext" -> handleScanForPlaintext(result)
            "exportVault" -> handleExportVault(result)
            "importVault" -> handleImportVault(result)
            "verifyPassword" -> handleVerifyPassword(call, result)
            "changePassword" -> handleChangePassword(call, result)
            // Multi-vault methods
            "listVaults" -> handleListVaults(result)
            "createVaultWithTitle" -> handleCreateVaultWithTitle(call, result)
            "importVaultWithTitle" -> handleImportVaultWithTitle(call, result)
            "importVaultFile" -> handleImportVaultFile(result)
            "pickVaultFile" -> handlePickVaultFile(result)
            "importVaultFromUri" -> handleImportVaultFromUri(call, result)
            "getVaultTitle" -> handleGetVaultTitle(call, result)
            "setVaultTitle" -> handleSetVaultTitle(call, result)
            "deleteVaultById" -> handleDeleteVaultById(call, result)
            "getForceDeleteAuthMode" -> result.success(secureKeyManager.forceDeleteAuthMethod().wireName)
            "forceDeleteVaultById" -> handleForceDeleteVaultById(call, result)
            "openVaultById" -> handleOpenVaultById(call, result)
            "exportVaultById" -> handleExportVaultById(call, result)
            else -> result.notImplemented()
        }
    }
    
    private fun handleCheckEnvironment(result: MethodChannel.Result) {
        val isSecure = securityManager.isEnvironmentSecure()
        result.success(mapOf("ok" to isSecure))
    }
    
    private fun handleVaultExists(result: MethodChannel.Result) {
        result.success(vaultBridge.vaultExists())
    }
    
    private fun handleIsVaultOpen(result: MethodChannel.Result) {
        result.success(vaultBridge.isVaultOpen())
    }
    
    private data class CreationChoice(val selected: KdfProfile, val declined: KdfProfile?)

    private suspend fun chooseCreationProfile(result: MethodChannel.Result): CreationChoice? {
        return try {
            val host = activity as? FragmentActivity ?: error("Activity unavailable")
            val plan = withContext(Dispatchers.IO) {
                check(vaultBridge.checkEnvironment()) { "Environment not supported" }
                engine.creationPlan()
            }
            val selected = kdfPrompt.choose(host, plan, manual = plan.choices(plan.baseline.bytes))
            if (selected == null || activity !== host || !KdfPrompt.inForeground(host)) {
                result.error("CANCELLED", "Vault creation cancelled.", null)
                null
            } else CreationChoice(selected, plan.stronger?.takeIf { selected == plan.baseline })
        } catch (e: Exception) {
            reportVaultFailure(e, result, "CREATE_FAILED")
            null
        }
    }

    private fun handleCreateVault(call: MethodCall, result: MethodChannel.Result) {
        val passphrase = passwordBytes(call, "passphrase", result, newCredential = true) ?: return

        launchPasswordCheck(result, passphrase) {
            val choice = chooseCreationProfile(result) ?: return@launchPasswordCheck
            vaultBridge.createVault(passphrase, choice.selected).fold(
                onSuccess = {
                    choice.declined?.let { kdfPrompt.rememberDecline(vaultRegistry.legacyPath(), it) }
                    result.success(true)
                },
                onFailure = { e -> reportVaultFailure(e, result, "CREATE_FAILED") }
            )
        }
    }

    private fun handleOpenVault(call: MethodCall, result: MethodChannel.Result) {
        val passphrase = passwordBytes(call, "passphrase", result) ?: return
        val vaultPath = vaultRegistry.legacyPath()

        val legacyId = vaultRegistry.listVaults().find { it.filename == "vault.dat" }?.id
        launchPasswordCheck(result, passphrase, path = vaultPath, registryId = legacyId) { limiterVaultId ->
            vaultBridge.openVault(passphrase).fold(
                onSuccess = {
                    pendingUnlock = engine.unlockSession(vaultPath)
                    result.success(true)
                },
                onFailure = { e ->
                    if (e is VaultException && e.isAuthError()) {
                        reportAuthFailure(limiterVaultId, result)
                    } else {
                        reportVaultFailure(e, result, "OPEN_FAILED")
                    }
                }
            )
        }
    }

    private fun handleCloseVault(result: MethodChannel.Result) {
        engine.interruptCopies()
        pendingUnlock = null
        approvedKdf = null
        scope.launch {
            closeMediaPlayers()
            vaultBridge.closeVault()
            result.success(true)
        }
    }

    private fun closeMediaPlayers() {
        try {
            videoPlayerManager.closeAll()
            videoSurfaces.values.forEach { it.release() }
            videoSurfaces.clear()
            videoTextures.values.forEach { it.release() }
            videoTextures.clear()
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "closeMediaPlayers: video cleanup failed: ${e.message}")
        }
        try {
            audioPlayerManager.closeAll()
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "closeMediaPlayers: audio cleanup failed: ${e.message}")
        }
    }
    
    private fun handleEnableWakelock(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        try {
            currentActivity.window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            SecureLog.d("VaultPlugin", "handleEnableWakelock: wakelock enabled")
            result.success(true)
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "handleEnableWakelock: failed: ${e.message}")
            result.error("WAKELOCK_FAILED", e.message, null)
        }
    }
    
    private fun handleDisableWakelock(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        try {
            currentActivity.window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            SecureLog.d("VaultPlugin", "handleDisableWakelock: wakelock disabled")
            result.success(true)
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "handleDisableWakelock: failed: ${e.message}")
            result.error("WAKELOCK_FAILED", e.message, null)
        }
    }
    
    private fun launchPicker(
        code: Int,
        kind: LocalPicker,
        result: MethodChannel.Result,
        cancelled: Any? = null,
        onSelected: suspend (LocalDocument) -> Any?
    ) {
        val host = activity
        if (host == null || pendingPicker != null || pendingExport != null) {
            result.error("PICKER_UNAVAILABLE", "Cannot start document picker", null)
            return
        }
        pendingPicker = PendingPicker(code, kind, result, cancelled, onSelected)
        isAwaitingActivityResult = true
        try {
            host.startActivityForResult(kind.intent(host), code)
        } catch (_: RuntimeException) {
            pendingPicker = null
            isAwaitingActivityResult = false
            result.error("PICKER_UNAVAILABLE", "Android's system document picker is unavailable.", null)
        }
    }

    private fun MethodChannel.Result.rejectStorage() {
        error(
            "LOCAL_STORAGE_ONLY",
            "Choose a file or folder under device storage or a mounted SD card. Cloud and unverified locations are blocked.",
            null
        )
    }

    // Dart can resubmit a URI independently of the picker, including after a volume was removed.
    private fun localImport(
        call: MethodCall,
        result: MethodChannel.Result,
        kind: LocalPicker = LocalPicker.FILE
    ): LocalDocument? {
        val raw = call.argument<String>("uri")
        if (raw == null) {
            result.error("INVALID_ARGUMENT", "URI required", null)
            return null
        }
        val document = activity?.let { LocalDocument.fromGrant(it, Uri.parse(raw), kind) }
        if (document == null) result.rejectStorage()
        return document
    }

    private fun handlePickFile(result: MethodChannel.Result) {
        launchPicker(PICK_FILE_REQUEST, LocalPicker.FILE, result) { document ->
            withContext(Dispatchers.IO) {
                mapOf(
                    "uri" to document.uri.toString(),
                    "name" to safFileHandler.getFileName(document),
                    "mimeType" to safFileHandler.getMimeType(document),
                    "size" to safFileHandler.getFileSize(document)
                )
            }
        }
    }

    // Older releases persisted read access even though each import uses a fresh picker.
    private fun releaseLegacyFolderGrants(resolver: ContentResolver) {
        val grants = try {
            resolver.persistedUriPermissions
        } catch (_: SecurityException) {
            return
        }
        for (grant in grants) {
            if (!grant.isReadPermission || !DocumentsContract.isTreeUri(grant.uri)) continue
            try {
                resolver.releasePersistableUriPermission(grant.uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } catch (_: SecurityException) {
                // Android may have revoked this grant since the list was read.
            }
        }
    }

    private fun handlePickFolder(result: MethodChannel.Result) {
        launchPicker(PICK_FOLDER_REQUEST, LocalPicker.FOLDER, result) { folder ->
            val ctx = activity ?: return@launchPicker null
            withContext(Dispatchers.IO) {
                val name = DocumentFile.fromTreeUri(ctx, folder.uri)?.name ?: "folder"
                mapOf("uri" to folder.uri.toString(), "name" to name)
            }
        }
    }

    private fun handleImportFile(call: MethodCall, result: MethodChannel.Result) {
        val document = localImport(call, result) ?: return
        val sessionId = call.argument<Number>("sessionId")?.toLong()
        
        // Check if vault is open before attempting import
        if (!vaultBridge.isVaultOpen()) {
            result.error("VAULT_NOT_OPEN", "Vault must be unlocked to import files", null)
            return
        }
        
        // SECURITY: Cleanup any stale pending imports before starting new import
        try {
            val cleaned = vaultBridge.cleanupStalePendingImports()
            if (cleaned > 0) {
                SecureLog.d("VaultPlugin", "Cleaned up $cleaned stale pending imports before file import")
            }
        } catch (e: Exception) {
            SecureLog.w("VaultPlugin", "Failed to cleanup stale imports: ${e.message}")
        }
        
        // Validate file
        SecureLog.d("VaultPlugin", "handleImportFile: validating file")
        when (val validation = safFileHandler.validateFile(document)) {
            is SafFileHandler.FileValidationResult.Valid -> {
                SecureLog.d("VaultPlugin", "handleImportFile: file valid, type=${validation.fileType}, name=${validation.name}, size=${validation.size}")
                scope.launch {
                    // SECURITY: Use streaming for large files to avoid OOM
                    val useStreaming = safFileHandler.shouldUseStreaming(document, validation.mimeType)
                    SecureLog.d("VaultPlugin", "handleImportFile: useStreaming=$useStreaming (size=${validation.size})")
                    
                    if (useStreaming) {
                        // Stream large files chunk by chunk
                        handleImportFileStreaming(document, validation, sessionId, result)
                    } else {
                        // Small files: read into memory (existing path)
                        handleImportFileSmall(document, validation, sessionId, result)
                    }
                }
            }
            is SafFileHandler.FileValidationResult.TooLarge -> {
                SecureLog.e("VaultPlugin", "handleImportFile: file too large ${validation.size}")
                result.error("FILE_TOO_LARGE", "File too large: ${validation.size} bytes", null)
            }
            SafFileHandler.FileValidationResult.UnknownSize -> {
                SecureLog.e("VaultPlugin", "handleImportFile: file size unknown")
                result.error("UNKNOWN_SIZE", "File size could not be determined", null)
            }
            SafFileHandler.FileValidationResult.Empty -> {
                SecureLog.e("VaultPlugin", "handleImportFile: file is empty")
                result.error("EMPTY_FILE", "File is empty", null)
            }
        }
    }

    private suspend fun handleImportFolder(call: MethodCall, result: MethodChannel.Result) {
        val tree = localImport(call, result, LocalPicker.FOLDER) ?: return
        val sessionId = call.argument<Number>("sessionId")?.toLong()

        if (!vaultBridge.isVaultOpen()) {
            SecureLog.e("VaultPlugin", "handleImportFolder: vault not open")
            result.error("VAULT_NOT_OPEN", "Vault must be unlocked to import folders", null)
            return
        }

        val ctx = activity
        if (ctx == null) {
            SecureLog.e("VaultPlugin", "handleImportFolder: no activity")
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        
        // SECURITY: Cleanup any stale pending imports before starting new folder import
        // This prevents issues where previous failed imports leave orphaned state
        try {
            val cleaned = vaultBridge.cleanupStalePendingImports()
            if (cleaned > 0) {
                SecureLog.d("VaultPlugin", "Cleaned up $cleaned stale pending imports before folder import")
            }
        } catch (e: Exception) {
            SecureLog.w("VaultPlugin", "Failed to cleanup stale imports: ${e.message}")
        }
        
        val root = DocumentFile.fromTreeUri(ctx, tree.uri)
        if (root == null) {
            SecureLog.e("VaultPlugin", "handleImportFolder: could not access folder")
            result.error("INVALID_FOLDER", "Could not access folder", null)
            return
        }

        val targets = mutableListOf<FolderImportTarget>()
        val skipped = try {
            withContext(Dispatchers.IO) {
                collectFolderTargets(ctx.contentResolver, tree, root, targets)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            result.error("INVALID_FOLDER", "Cannot read folder or folder exceeds import limits", null)
            return
        }

        if (targets.isEmpty()) {
            SecureLog.e("VaultPlugin", "handleImportFolder: folder is empty")
            result.error("EMPTY_FOLDER", "Folder is empty or contains no importable files", null)
            return
        }

        val totalBytes = targets.sumOf { it.validation.size }
        val importId = ByteArray(16).also { importIdRandom.nextBytes(it) }
        emitImportProgress(
            importId = importId,
            bytesWritten = 0,
            totalBytes = totalBytes,
            chunksCompleted = 0,
            totalChunks = targets.size,
            sessionId = sessionId
        )

        scope.launch {
            val imported = mutableListOf<Map<String, Any>>()
            var bytesWritten = 0L
            var completedFiles = 0

            for (target in targets) {
                val validation = target.validation
                val useStreaming = safFileHandler.shouldUseStreaming(target.document, validation.mimeType)
                // FIXED: Use only the file name, folder mapping is handled separately by Dart
                // Previously used fullName with folder path which caused file names like "Folder/file.txt"
                val fileName = validation.name

                if (useStreaming) {
                    var fileId: ByteArray? = null
                    var hadError = false
                    var streamingImportId: ByteArray? = null
                    streamingImportHandler.importFileStreaming(target.document, fileName)
                        .catch { e ->
                            hadError = true
                            // Cleanup pending import on error
                            streamingImportId?.let { id ->
                                try {
                                    streamingImportHandler.abortImport(id)
                                } catch (_: Exception) {}
                            }
                            emitImportProgress(
                                importId = importId,
                                bytesWritten = bytesWritten,
                                totalBytes = totalBytes,
                                chunksCompleted = completedFiles,
                                totalChunks = targets.size,
                                sessionId = sessionId,
                                error = e.message ?: "Streaming import failed"
                            )
                            result.error("IMPORT_FAILED", e.message, null)
                        }
                        .collect { progress ->
                            // Track the streaming import ID for cleanup on error
                            if (streamingImportId == null && progress.importId.any { it != 0.toByte() }) {
                                streamingImportId = progress.importId
                            }
                            if (hadError) return@collect
                            if (progress.error != null) {
                                // Cleanup pending import on error
                                streamingImportId?.let { id ->
                                    try {
                                        streamingImportHandler.abortImport(id)
                                    } catch (_: Exception) {}
                                }
                                emitImportProgress(
                                    importId = importId,
                                    bytesWritten = bytesWritten,
                                    totalBytes = totalBytes,
                                    chunksCompleted = completedFiles,
                                    totalChunks = targets.size,
                                    sessionId = sessionId,
                                    error = progress.error
                                )
                                result.error("IMPORT_FAILED", progress.error, null)
                                hadError = true
                                return@collect
                            }
                            val aggregate = bytesWritten + progress.bytesWritten
                            emitImportProgress(
                                importId = importId,
                                bytesWritten = aggregate,
                                totalBytes = totalBytes,
                                chunksCompleted = completedFiles,
                                totalChunks = targets.size,
                                sessionId = sessionId
                            )
                            if (progress.isComplete && progress.fileId != null) {
                                fileId = progress.fileId
                            }
                        }
                    if (hadError) return@launch
                    if (fileId == null) {
                        result.error("IMPORT_FAILED", "Streaming import failed", null)
                        return@launch
                    }
                    bytesWritten += validation.size
                    completedFiles++
                    emitImportProgress(
                        importId = importId,
                        bytesWritten = bytesWritten,
                        totalBytes = totalBytes,
                        chunksCompleted = completedFiles,
                        totalChunks = targets.size,
                        isComplete = completedFiles == targets.size,
                        sessionId = sessionId
                    )
                    imported.add(
                        mapOf(
                            "fileId" to fileId!!.toList(),
                            "folder" to target.folder,
                            "name" to validation.name,
                            "size" to validation.size
                        )
                    )
                } else {
                    var data: ByteArray? = null
                    try {
                        data = withContext(Dispatchers.IO) { safFileHandler.readFileBytes(target.document) }
                        if (data == null) {
                            result.error("READ_FAILED", "Could not read file", null)
                            return@launch
                        }
                        val importResult = vaultBridge.importFile(
                            data = data,
                            type = validation.fileType,
                            name = fileName,
                            mime = validation.mimeType
                        )
                        if (importResult.isFailure) {
                            result.error("IMPORT_FAILED", importResult.exceptionOrNull()?.message, null)
                            return@launch
                        }
                        val fileId = importResult.getOrThrow()
                        bytesWritten += validation.size
                        completedFiles++
                        emitImportProgress(
                            importId = importId,
                            bytesWritten = bytesWritten,
                            totalBytes = totalBytes,
                            chunksCompleted = completedFiles,
                            totalChunks = targets.size,
                            isComplete = completedFiles == targets.size,
                            sessionId = sessionId
                        )
                        imported.add(
                            mapOf(
                                "fileId" to fileId.toList(),
                                "folder" to target.folder,
                                "name" to validation.name,
                                "size" to validation.size
                            )
                        )
                    } finally {
                        SafFileHandler.secureZeroize(data)
                        // Hint GC to reclaim memory after each file
                        if (completedFiles % 10 == 0) {
                            System.gc()
                        }
                    }
                }
            }

            SecureLog.d("VaultPlugin", "handleImportFolder: completed, imported ${imported.size} files, skipped=$skipped")
            for (item in imported) {
                SecureLog.d("VaultPlugin", "handleImportFolder: file=${item["name"]}, folder=${item["folder"]}")
            }
            result.success(
                mapOf(
                    "files" to imported,
                    "skipped" to skipped
                )
            )
        }
    }

    private suspend fun collectFolderTargets(
        resolver: ContentResolver,
        tree: LocalDocument,
        root: DocumentFile,
        targets: MutableList<FolderImportTarget>
    ): Int {
        data class Folder(val document: LocalDocument, val path: String, val depth: Int)
        val rootName = root.name ?: "folder"
        require(rootName.toByteArray().size <= 4096)
        val folders = ArrayDeque<Folder>()
        folders.add(Folder(tree, rootName, 0))
        val visited = mutableSetOf(tree.id)
        val columns = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE)
        var scanned = 0
        var skipped = 0
        while (folders.isNotEmpty()) {
            currentCoroutineContext().ensureActive()
            check(vaultBridge.isVaultOpen())
            val folder = folders.removeFirst()
            val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree.uri, folder.document.id)
            // Read the cursor incrementally so the budget also bounds a single large folder.
            val cursor = resolver.query(children, columns, null, null, null)
                ?: throw IOException("Directory unavailable")
            cursor.use {
                while (it.moveToNext()) {
                    currentCoroutineContext().ensureActive()
                    require(++scanned <= 10_000)
                    val id = it.getString(0)
                    require(!id.isNullOrEmpty())
                    if (!visited.add(id)) {
                        skipped++
                        continue
                    }
                    val child = folder.document.child(id)
                    if (it.getString(2) == Document.MIME_TYPE_DIR) {
                        val name = it.getString(1) ?: "folder"
                        val path = "${folder.path}/$name"
                        require(folder.depth < 64 && path.toByteArray().size <= 4096)
                        folders.add(Folder(child, path, folder.depth + 1))
                    } else {
                        val validation = safFileHandler.validateFile(child)
                        if (validation is SafFileHandler.FileValidationResult.Valid) {
                            require(targets.size < 5000)
                            targets.add(FolderImportTarget(child, validation, folder.path))
                        } else {
                            skipped++
                        }
                    }
                }
            }
        }
        return skipped
    }

    /**
     * Import small files (<10MB) by reading entirely into memory
     * SECURITY: Zeroizes plaintext after import
     */
    private suspend fun handleImportFileSmall(
        document: LocalDocument,
        validation: SafFileHandler.FileValidationResult.Valid,
        sessionId: Long?,
        result: MethodChannel.Result
    ) {
        var data: ByteArray? = null
        val importId = ByteArray(16).also { importIdRandom.nextBytes(it) }
        emitImportProgress(
            importId = importId,
            bytesWritten = 0,
            totalBytes = validation.size,
            chunksCompleted = 0,
            totalChunks = 1,
            sessionId = sessionId
        )
        try {
            SecureLog.d("VaultPlugin", "handleImportFileSmall: reading file bytes")
            data = withContext(Dispatchers.IO) { safFileHandler.readFileBytes(document) }
            if (data == null) {
                SecureLog.e("VaultPlugin", "handleImportFileSmall: readFileBytes returned null")
                emitImportProgress(
                    importId = importId,
                    bytesWritten = 0,
                    totalBytes = validation.size,
                    chunksCompleted = 0,
                    totalChunks = 1,
                    sessionId = sessionId,
                    error = "Read failed"
                )
                result.error("READ_FAILED", "Could not read file", null)
                return
            }
            SecureLog.d("VaultPlugin", "handleImportFileSmall: read ${data.size} bytes, calling vaultBridge.importFile")
            
            vaultBridge.importFile(
                data = data,
                type = validation.fileType,
                name = validation.name,
                mime = validation.mimeType
            ).fold(
                onSuccess = { fileId ->
                    SecureLog.d("VaultPlugin", "handleImportFileSmall: success, fileId=${fileId.toList()}")
                    emitImportProgress(
                        importId = importId,
                        bytesWritten = validation.size,
                        totalBytes = validation.size,
                        chunksCompleted = 1,
                        totalChunks = 1,
                        isComplete = true,
                        sessionId = sessionId
                    )
                    result.success(mapOf(
                        "fileId" to fileId.toList(),
                        "name" to validation.name,
                        "size" to validation.size
                    ))
                },
                onFailure = { e ->
                    SecureLog.e("VaultPlugin", "handleImportFileSmall: vaultBridge.importFile failed: ${e.message}")
                    emitImportProgress(
                        importId = importId,
                        bytesWritten = 0,
                        totalBytes = validation.size,
                        chunksCompleted = 0,
                        totalChunks = 1,
                        sessionId = sessionId,
                        error = e.message ?: "Import failed"
                    )
                    result.error("IMPORT_FAILED", e.message, null)
                }
            )
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "handleImportFileSmall: exception: ${e.message}", e)
            emitImportProgress(
                importId = importId,
                bytesWritten = 0,
                totalBytes = validation.size,
                chunksCompleted = 0,
                totalChunks = 1,
                sessionId = sessionId,
                error = e.message ?: "Import failed"
            )
            result.error("IMPORT_FAILED", "Exception: ${e.message}", null)
        } finally {
            // SECURITY: Zeroize plaintext data after import
            SafFileHandler.secureZeroize(data)
        }
    }
    
    /**
     * Import large files (>10MB) using TRUE streaming to avoid OOM
     * SECURITY: Never holds more than 2 chunks in memory, zeroizes each chunk after encryption
     * Supports files up to 50GB with resume capability
     */
    private suspend fun handleImportFileStreaming(
        document: LocalDocument,
        validation: SafFileHandler.FileValidationResult.Valid,
        sessionId: Long?,
        result: MethodChannel.Result
    ) {
        SecureLog.d("VaultPlugin", "handleImportFileStreaming: starting TRUE streaming import for ${validation.name}")
        
        scope.launch {
            streamingImportHandler.importFileStreaming(document)
                .catch { e ->
                    SecureLog.e("VaultPlugin", "Streaming import error: ${e.message}", e)
                    result.error("IMPORT_FAILED", e.message, null)
                }
                .collect { progress ->
                    // Send progress to Flutter via EventChannel
                    importProgressSink?.success(mapOf(
                        "importId" to progress.importId.toList(),
                        "bytesWritten" to progress.bytesWritten,
                        "totalBytes" to progress.totalBytes,
                        "chunksCompleted" to progress.chunksCompleted,
                        "totalChunks" to progress.totalChunks,
                        "percentage" to progress.percentage,
                        "isComplete" to progress.isComplete,
                        "error" to progress.error,
                        "sessionId" to sessionId
                    ))
                    
                    // Handle completion or error
                    if (progress.isComplete && progress.fileId != null) {
                        result.success(mapOf(
                            "fileId" to progress.fileId.toList(),
                            "name" to validation.name,
                            "size" to validation.size
                        ))
                    } else if (progress.error != null) {
                        result.error("IMPORT_FAILED", progress.error, null)
                    }
                }
        }
    }
    
    /**
     * Handle streaming import from Flutter method call
     */
    private fun handleImportFileStreaming(call: MethodCall, result: MethodChannel.Result) {
        val document = localImport(call, result) ?: return
        val sessionId = call.argument<Number>("sessionId")?.toLong()
        
        if (!vaultBridge.isVaultOpen()) {
            result.error("VAULT_NOT_OPEN", "Vault must be unlocked to import files", null)
            return
        }
        
        when (val validation = safFileHandler.validateFile(document)) {
            is SafFileHandler.FileValidationResult.Valid -> {
                scope.launch {
                    handleImportFileStreaming(document, validation, sessionId, result)
                }
            }
            is SafFileHandler.FileValidationResult.TooLarge -> {
                result.error("FILE_TOO_LARGE", "File too large: ${validation.size} bytes (max 50GB)", null)
            }
            SafFileHandler.FileValidationResult.UnknownSize -> {
                result.error("UNKNOWN_SIZE", "File size could not be determined", null)
            }
            SafFileHandler.FileValidationResult.Empty -> {
                result.error("EMPTY_FILE", "File is empty", null)
            }
        }
    }

    private fun handleImportBytes(call: MethodCall, result: MethodChannel.Result) {
        val data = call.argument<ByteArray>("data")
        val name = call.argument<String>("name")
        val mime = call.argument<String>("mime")
        val type = call.argument<Number>("type")?.toInt() ?: VaultEngine.FILE_TYPE_TXT
        SecureLog.d("VaultPlugin", "handleImportBytes: name=$name, size=${data?.size}, type=$type")

        if (data == null || name == null || name.isBlank()) {
            SecureLog.e("VaultPlugin", "handleImportBytes: invalid argument")
            result.error("INVALID_ARGUMENT", "Data and name required", null)
            return
        }
        if (!vaultBridge.isVaultOpen()) {
            SecureLog.e("VaultPlugin", "handleImportBytes: vault not open")
            result.error("VAULT_NOT_OPEN", "Vault must be unlocked to import data", null)
            return
        }

        scope.launch {
            try {
                vaultBridge.importFile(
                    data = data,
                    type = type,
                    name = name,
                    mime = mime
                ).fold(
                    onSuccess = { fileId -> 
                        SecureLog.d("VaultPlugin", "handleImportBytes: success, fileId=${fileId.take(4)}")
                        result.success(fileId.toList()) 
                    },
                    onFailure = { e -> 
                        SecureLog.e("VaultPlugin", "handleImportBytes: failed: ${e.message}")
                        result.error("IMPORT_FAILED", e.message, null) 
                    }
                )
            } finally {
                SafFileHandler.secureZeroize(data)
            }
        }
    }
    
    /**
     * List pending imports that can be resumed
     */
    private fun handleListPendingImports(result: MethodChannel.Result) {
        val pending = streamingImportHandler.getPendingImports()
        result.success(pending.map { state ->
            mapOf(
                "importId" to state.importId.toList(),
                "fileId" to state.fileId.toList(),
                "fileName" to state.fileName,
                "mimeType" to state.mimeType,
                "fileType" to state.fileType,
                "fileSize" to state.fileSize,
                "totalChunks" to state.totalChunks,
                "completedChunks" to state.completedChunks,
                "progress" to state.progress,
                "createdAt" to state.createdAt,
                "updatedAt" to state.updatedAt
            )
        })
    }
    
    /**
     * Abort a pending import
     */
    private fun handleAbortImport(call: MethodCall, result: MethodChannel.Result) {
        val importIdList = call.argument<List<Int>>("importId")
        if (importIdList == null) {
            result.error("INVALID_ARGUMENT", "Import ID required", null)
            return
        }
        
        val importId = importIdList.map { it.toByte() }.toByteArray()
        streamingImportHandler.abortImport(importId).fold(
            onSuccess = { result.success(true) },
            onFailure = { e -> result.error("ABORT_FAILED", e.message, null) }
        )
    }
    
    private fun handleReadFile(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "File ID required", null)
            return
        }
        
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        
        scope.launch {
            vaultBridge.readFile(fileId).fold(
                onSuccess = { data ->
                    try {
                        result.success(data)
                    } finally {
                        data.fill(0)
                    }
                },
                onFailure = { e -> result.error("READ_FAILED", e.message, null) }
            )
        }
    }

    private fun handleReadTextPreview(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        val maxBytes = call.argument<Int>("maxBytes") ?: (1024 * 1024) // Default 1MB
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "File ID required", null)
            return
        }
        
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        
        scope.launch {
            vaultBridge.readTextPreview(fileId, maxBytes).fold(
                onSuccess = { preview ->
                    try {
                        result.success(mapOf(
                            "data" to preview.data,
                            "truncated" to preview.truncated,
                            "totalSize" to preview.totalSize
                        ))
                    } finally {
                        preview.data.fill(0)
                    }
                },
                onFailure = { e -> result.error("READ_FAILED", e.message, null) }
            )
        }
    }

    private fun handleRenderPdfPage(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "File ID required", null)
            return
        }

        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        val pageIndex = call.argument<Int>("pageIndex") ?: 0
        val width = call.argument<Int>("width") ?: 1080

        scope.launch {
            try {
                if (!securityManager.isEnvironmentSecure()) {
                    result.error("ENVIRONMENT_UNSUPPORTED", "Environment not supported", null)
                    return@launch
                }

                val rendered = withContext(Dispatchers.IO) {
                    val data = vaultBridge.readFile(fileId).getOrThrow()
                    try {
                        renderPdfPageInMemory(data, pageIndex, width)
                    } finally {
                        data.fill(0)
                    }
                }
                try {
                    result.success(rendered)
                } finally {
                    (rendered["png"] as? ByteArray)?.fill(0)
                }
            } catch (e: Exception) {
                SecureLog.e("VaultPlugin", "handleRenderPdfPage failed: ${e.message}")
                result.error("PDF_RENDER_FAILED", e.message, null)
            }
        }
    }

    private fun renderPdfPageInMemory(
        pdfData: ByteArray,
        requestedPageIndex: Int,
        requestedWidth: Int
    ): Map<String, Any> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            throw IllegalStateException("Secure in-memory PDF preview requires Android 11+")
        }

        var fd: FileDescriptor? = null
        try {
            fd = Os.memfd_create("noleak_pdf_preview", OsConstants.MFD_CLOEXEC)
            var offset = 0
            while (offset < pdfData.size) {
                offset += Os.write(fd, pdfData, offset, pdfData.size - offset)
            }
            Os.lseek(fd, 0, OsConstants.SEEK_SET)

            ParcelFileDescriptor.dup(fd).use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    val pageCount = renderer.pageCount
                    if (pageCount <= 0) throw IllegalStateException("PDF has no pages")

                    val pageIndex = requestedPageIndex.coerceIn(0, pageCount - 1)
                    renderer.openPage(pageIndex).use { page ->
                        val pageWidth = page.width
                        val pageHeight = page.height
                        if (pageWidth <= 0 || pageHeight <= 0) {
                            throw IllegalStateException("PDF page has invalid dimensions")
                        }
                        val width = requestedWidth.coerceIn(320, 1600)
                        val scale = minOf(
                            width.toDouble() / pageWidth,
                            MAX_PDF_PREVIEW_SIDE.toDouble() / pageWidth,
                            MAX_PDF_PREVIEW_SIDE.toDouble() / pageHeight,
                            sqrt(MAX_PDF_PREVIEW_PIXELS.toDouble() / (pageWidth.toDouble() * pageHeight))
                        )
                        val bitmapWidth = (pageWidth * scale).toInt().coerceAtLeast(1)
                        val bitmapHeight = (pageHeight * scale).toInt().coerceAtLeast(1)
                        if (bitmapWidth > MAX_PDF_PREVIEW_SIDE ||
                            bitmapHeight > MAX_PDF_PREVIEW_SIDE ||
                            bitmapWidth.toLong() * bitmapHeight > MAX_PDF_PREVIEW_PIXELS) {
                            throw IllegalStateException("PDF preview exceeds safe dimensions")
                        }
                        val bitmap = Bitmap.createBitmap(bitmapWidth, bitmapHeight, Bitmap.Config.ARGB_8888)
                        try {
                            Canvas(bitmap).drawColor(Color.WHITE)
                            page.render(
                                bitmap,
                                null,
                                Matrix().apply { postScale(scale.toFloat(), scale.toFloat()) },
                                PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY
                            )
                            val output = BoundedPreviewOutputStream(MAX_PDF_PREVIEW_BYTES)
                            output.use {
                                bitmap.compress(Bitmap.CompressFormat.PNG, 90, it)
                                return mapOf(
                                    "png" to it.toByteArray(),
                                    "pageIndex" to pageIndex,
                                    "pageCount" to pageCount
                                )
                            }
                        } finally {
                            bitmap.recycle()
                        }
                    }
                }
            }
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }
    
    private fun handleVaultStorage(call: MethodCall, result: MethodChannel.Result) {
        val id = call.argument<String>("vaultId")
        val path = if (id == null) vaultRegistry.legacyPath() else vaultRegistry.getVaultPath(id)
        val session = path?.let { engine.unlockSession(it) }
        if (session == null || pendingUnlock != null) {
            result.error("VAULT_LOCKED", "Unlock the vault first.", null)
            return
        }
        val deleting = call.method == "deleteSelection"
        val failure = if (deleting) "DELETE_FAILED" else "CLEANUP_FAILED"
        scope.launch {
            try {
                if (deleting) {
                    val ids = requireNotNull(call.argument<ByteArray>("ids"))
                    result.success(vaultBridge.deleteSelection(session, ids).getOrThrow())
                } else {
                    val threshold = requireNotNull(call.argument<Int>("threshold"))
                    val manual = call.argument<Boolean>("manual") == true
                    val request = requireNotNull(call.argument<Int>("request"))
                    val status = vaultBridge.compact(session, threshold, manual) { done, total ->
                        scope.launch {
                            emitTransferProgress("compact_$request", done, total, done == total)
                        }
                    }.getOrThrow()
                    result.success(status)
                }
            } catch (error: Exception) {
                reportVaultFailure(error, result, failure)
            }
        }
    }

    private fun handleDeleteFile(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "File ID required", null)
            return
        }
        
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        SecureLog.d("VaultPlugin", "handleDeleteFile: deleting file ${fileIdList.take(4)}...")
        
        scope.launch {
            vaultBridge.deleteFile(fileId).fold(
                onSuccess = { 
                    SecureLog.d("VaultPlugin", "handleDeleteFile: file deleted successfully")
                    result.success(true) 
                },
                onFailure = { e -> 
                    SecureLog.e("VaultPlugin", "handleDeleteFile: delete failed: ${e.message}")
                    reportVaultFailure(e, result, "DELETE_FAILED")
                }
            )
        }
    }

    private fun handleCopyFile(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "File ID required", null)
            return
        }
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        SecureLog.d("VaultPlugin", "handleCopyFile: copying file ${fileIdList.take(4)}...")
        
        scope.launch {
            vaultBridge.copyFile(fileId).fold(
                onSuccess = { newId -> 
                    SecureLog.d("VaultPlugin", "handleCopyFile: file copied successfully, newId=${newId.take(4)}...")
                    result.success(newId.toList()) 
                },
                onFailure = { e -> 
                    SecureLog.e("VaultPlugin", "handleCopyFile: copy failed: ${e.message}")
                    result.error("COPY_FAILED", e.message, null) 
                }
            )
        }
    }

    private fun handleExportFile(call: MethodCall, result: MethodChannel.Result) {
        if (!securityManager.isEnvironmentSecure()) {
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }

        val fileIdList = call.argument<List<Int>>("fileId")
        val suggestedName = call.argument<String>("suggestedName")
        
        if (fileIdList == null || suggestedName.isNullOrEmpty()) {
            result.error("INVALID_ARGUMENT", "File ID and suggested name required", null)
            return
        }
        
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        SecureLog.d("VaultPlugin", "handleExportFile: exporting file ${fileIdList.take(4)}..., name=$suggestedName")
        
        val engine = VaultEngine.getInstance(activity ?: return result.error("NO_ACTIVITY", "No activity", null))
        val path = engine.getCurrentVaultPath()
        val token = path?.let { engine.beginVaultExport(it).getOrNull() }
        if (path == null || token == null) {
            result.error("VAULT_UNVERIFIED", "Reopen the vault before exporting.", null)
            return
        }
        launchPicker(EXPORT_FILE_REQUEST, LocalPicker.EXPORT, result, false) { folder ->
            engine.isVaultExportCurrent(path, token) &&
                exportFileToUri(fileId, folder, suggestedName, path, token)
        }
    }

    private fun getMimeTypeFromName(name: String): String {
        val extension = name.substringAfterLast('.', "").lowercase()
        return when (extension) {
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "bmp" -> "image/bmp"
            "mp4" -> "video/mp4"
            "mkv" -> "video/x-matroska"
            "avi" -> "video/x-msvideo"
            "mov" -> "video/quicktime"
            "webm" -> "video/webm"
            "mp3" -> "audio/mpeg"
            "wav" -> "audio/wav"
            "aac" -> "audio/aac"
            "ogg" -> "audio/ogg"
            "opus" -> "audio/opus"
            "flac" -> "audio/flac"
            "m4a" -> "audio/mp4"
            "pdf" -> "application/pdf"
            "doc" -> "application/msword"
            "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            "xls" -> "application/vnd.ms-excel"
            "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            "ppt" -> "application/vnd.ms-powerpoint"
            "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            "txt" -> "text/plain"
            "csv" -> "text/csv"
            "json" -> "application/json"
            "xml" -> "application/xml"
            "zip" -> "application/zip"
            "rar" -> "application/x-rar-compressed"
            "7z" -> "application/x-7z-compressed"
            else -> "application/octet-stream"
        }
    }

    private fun cleanupStalePlaintextCache(cacheDir: File) {
        cacheDir.listFiles()?.forEach { file ->
            val name = file.name
            if (name.startsWith("export_temp_") || name.endsWith(".pdf")) {
                secureDeleteFile(file)
            }
        }
    }

    private fun cleanupStaleEncryptedVaultTemps(cacheDir: File, vaultDir: File) {
        cacheDir.listFiles()?.forEach { file ->
            if (file.isFile && (file.name.startsWith("vault_import_") ||
                    file.name.startsWith("vault_export_")) &&
                file.name.endsWith(".tmp")) {
                file.delete()
            }
        }
        vaultDir.listFiles()?.forEach { file ->
            if (file.isFile && (file.name.endsWith(".dat.tmp") ||
                    file.name.startsWith(".import_") && file.name.endsWith(".tmp") ||
                    file.name.endsWith(".import.tmp"))) {
                file.delete()
            }
        }
    }

    private fun secureDeleteFile(file: File) {
        try {
            if (!file.exists() || !file.isFile) return
            file.outputStream().use { out ->
                val zeros = ByteArray(64 * 1024)
                var remaining = file.length()
                while (remaining > 0) {
                    val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                    out.write(zeros, 0, toWrite)
                    remaining -= toWrite
                }
                out.flush()
            }
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "secureDeleteFile: wipe failed: ${e.message}")
        } finally {
            try {
                file.delete()
            } catch (_: Exception) {}
        }
    }

    private fun handleRenameFile(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        val name = call.argument<String>("name")?.trim()
        val allowSystem = call.argument<Boolean>("allowSystem") ?: false
        SecureLog.d("VaultPlugin", "handleRenameFile: name=$name, allowSystem=$allowSystem, fileId=${fileIdList?.take(4)}")
        
        if (fileIdList == null || name.isNullOrEmpty()) {
            SecureLog.e("VaultPlugin", "handleRenameFile: invalid argument")
            result.error("INVALID_ARGUMENT", "File ID and name required", null)
            return
        }
        if (name.length > 4096 || (!allowSystem && name.startsWith("__"))) {
            SecureLog.e("VaultPlugin", "handleRenameFile: invalid file name")
            result.error("INVALID_ARGUMENT", "Invalid file name", null)
            return
        }
        if (allowSystem && name.startsWith("__") && !isAllowedSystemFileName(name)) {
            SecureLog.e("VaultPlugin", "handleRenameFile: invalid system file name")
            result.error("INVALID_ARGUMENT", "Invalid system file name", null)
            return
        }

        val fileId = fileIdList.map { it.toByte() }.toByteArray()

        scope.launch {
            vaultBridge.renameFile(fileId, name).fold(
                onSuccess = { 
                    SecureLog.d("VaultPlugin", "handleRenameFile: success")
                    result.success(true) 
                },
                onFailure = { e -> 
                    SecureLog.e("VaultPlugin", "handleRenameFile: failed: ${e.message}")
                    reportVaultFailure(e, result, "RENAME_FAILED")
                }
            )
        }
    }

    private fun isAllowedSystemFileName(name: String): Boolean {
        return when (name) {
            "__folder_map__",
            "__folder_map__.tmp",
            "__vault_title__",
            "__vault_title__.tmp" -> true
            else -> false
        }
    }
    
    private fun handleGetEntryCount(result: MethodChannel.Result) {
        result.success(vaultBridge.getEntryCount())
    }
    
    private fun handleListFiles(result: MethodChannel.Result) {
        scope.launch {
            vaultBridge.listFiles().fold(
                onSuccess = { entries ->
                    result.success(entries.map { entry ->
                        mapOf(
                            "fileId" to entry.fileId.toList(),
                            "name" to entry.name,
                            "type" to entry.type,
                            "size" to entry.size,
                            "createdAt" to entry.createdAt,
                            "mimeType" to entry.mimeType,
                            "chunkCount" to entry.chunkCount
                        )
                    })
                },
                onFailure = { e ->
                    result.error("LIST_FAILED", e.message, null)
                }
            )
        }
    }
    
    private fun handleAuthenticateBiometric(result: MethodChannel.Result, forUnlock: Boolean = false) {
        val host = activity as? FragmentActivity
        if (host == null) {
            result.error("NO_ACTIVITY", "FragmentActivity required", null)
            return
        }
        val unlock = pendingUnlock
        secureKeyManager.authenticateWithBiometric(
            activity = host,
            onSuccess = {
                if (!forUnlock) {
                    result.success(true)
                } else if (unlock == null || pendingUnlock !== unlock ||
                    engine.unlockSession(unlock.path) != unlock) {
                    result.error("AUTH_FAILED", "Unlock session expired.", null)
                } else {
                    pendingUnlock = null
                    passwordRateLimiter.recordSuccess(File(unlock.path).name)
                    scope.launch { finishUnlock(host, unlock, result) }
                }
            },
            onError = { error -> result.error("AUTH_FAILED", error, null) }
        )
    }

    private suspend fun finishUnlock(
        host: FragmentActivity, session: UnlockSession, result: MethodChannel.Result
    ) {
        try {
            val plan = withContext(Dispatchers.IO) { engine.upgradePlan(session) }
            val target = plan?.stronger
            val selected = plan?.let { kdfPrompt.choose(host, it, session.path) }
            if (activity !== host || !KdfPrompt.inForeground(host) ||
                engine.unlockSession(session.path) != session || !vaultBridge.checkEnvironment() ||
                (target != null && selected == null)) {
                result.error("CANCELLED", "Unlock cancelled. Please try again.", null)
            } else if (target != null && selected == target) {
                // Only the one-time approval crosses the channel. No native password is retained.
                val approval = ApprovedKdf(session, target)
                approvedKdf = approval
                result.success(approval.id)
            } else {
                if (target != null) kdfPrompt.rememberDecline(session.path, target)
                result.success(true)
            }
        } catch (e: Exception) {
            reportVaultFailure(e, result, "OPEN_FAILED")
        }
    }

    private fun chooseVaultKdf(result: MethodChannel.Result) {
        approvedKdf = null
        val host = activity as? FragmentActivity
        val session = engine.getCurrentVaultPath()?.let { engine.unlockSession(it) }
        if (host == null || session == null || pendingUnlock != null) {
            result.error("AUTH_FAILED", "Unlock your vault first.", null)
            return
        }
        scope.launch {
            try {
                val (plan, choices) = withContext(Dispatchers.IO) { engine.manualChoices(session) }
                if (choices.isEmpty()) {
                    result.error("KDF_LIMIT", "Current profile: ${plan.baseline.description}. No higher profile is available on this device.", null)
                    return@launch
                }
                val selected = kdfPrompt.choose(host, plan, session.path, choices)
                if (selected == null || selected !in choices) {
                    result.success(null)
                    return@launch
                }
                secureKeyManager.authenticateWithBiometric(host, onSuccess = {
                    if (activity !== host || !KdfPrompt.inForeground(host) ||
                        session != engine.unlockSession(session.path)) {
                        result.error("AUTH_FAILED", "Unlock session expired.", null)
                    } else {
                        val approval = ApprovedKdf(session, selected,
                            expires = android.os.SystemClock.elapsedRealtime() + 90_000L)
                        approvedKdf = approval
                        result.success(approval.id)
                    }
                }, onError = { result.error("AUTH_FAILED", it, null) })
            } catch (e: Exception) {
                reportVaultFailure(e, result, "UPGRADE_FAILED")
            }
        }
    }

    private fun handleUpgradeVaultKdf(call: MethodCall, result: MethodChannel.Result) {
        val approval = approvedKdf
        approvedKdf = null
        val password = passwordBytes(call, "password", result) ?: return
        val host = activity as? FragmentActivity
        if (approval == null || approval.id != call.argument<String>("id") || host == null ||
            !KdfPrompt.inForeground(host) || android.os.SystemClock.elapsedRealtime() >= approval.expires) {
            VaultEngine.secureZeroize(password)
            result.error("AUTH_FAILED", "Unlock session expired.", null)
            return
        }
        launchPasswordCheck(result, password, path = approval.session.path) { id ->
            try {
                vaultBridge.upgradeKdf(approval.session, password, approval.profile).fold(
                    onSuccess = { result.success(true) },
                    onFailure = { error ->
                        if (error is VaultException && error.isAuthError()) reportAuthFailure(id, result)
                        else reportVaultFailure(error, result, "UPGRADE_FAILED")
                    }
                )
            } catch (e: Exception) {
                reportVaultFailure(e, result, "UPGRADE_FAILED")
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode == CONFIRM_CREDENTIAL_DELETE_REQUEST) {
            val deferred = pendingCredentialDelete
            pendingCredentialDelete = null
            deferred?.complete(resultCode == Activity.RESULT_OK)
            return true
        }
        val picker = pendingPicker?.takeIf { it.code == requestCode } ?: return false
        pendingPicker = null
        isAwaitingActivityResult = false
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            picker.result.success(picker.cancelled)
            return true
        }
        val document = activity?.let { LocalDocument.fromGrant(it, uri, picker.kind) }
        if (document == null) {
            picker.result.rejectStorage()
            return true
        }
        scope.launch {
            val value = try {
                picker.onSelected(document)
            } catch (e: VaultException) {
                reportVaultFailure(e, picker.result, "DOCUMENT_ERROR")
                return@launch
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                picker.result.error("DOCUMENT_ERROR", "Cannot access the selected local document.", null)
                return@launch
            }
            if (picker.kind == LocalPicker.EXPORT && value == false) {
                picker.result.error("EXPORT_FAILED", "Could not save the export in this folder.", null)
            } else {
                picker.result.success(value)
            }
        }
        return true
    }

    private suspend fun exportFileToUri(fileId: ByteArray, folder: LocalDocument, name: String, path: String, token: LongArray): Boolean {
        val ctx = activity ?: return false
        var created: LocalDocument? = null
        var bytesWritten = 0L
        var totalBytes = 0L
        var lastPercent = -1

        suspend fun reportProgress(isComplete: Boolean = false, error: String? = null) {
            val percent = if (totalBytes > 0) {
                ((bytesWritten * 100) / totalBytes).toInt()
            } else {
                0
            }
            if (!isComplete && error == null && percent == lastPercent) return
            lastPercent = percent
            withContext(Dispatchers.Main) {
                emitTransferProgress(
                    "export_file",
                    bytesWritten,
                    totalBytes,
                    isComplete,
                    error
                )
            }
        }

        return try {
            val entry = vaultBridge.listFiles().getOrThrow()
                .firstOrNull { it.fileId.contentEquals(fileId) }
                ?: throw IllegalStateException("File not found")
            totalBytes = entry.size
            reportProgress()

            withContext(Dispatchers.IO) {
                val file = folder.createFile(ctx.contentResolver, getMimeTypeFromName(name), name)
                created = file
                val output = ctx.contentResolver.openOutputStream(file.uri)
                    ?: throw IllegalStateException("Could not open export destination")
                output.use {
                    if (entry.chunkCount > 0) {
                        for (chunkIndex in 0 until entry.chunkCount) {
                            val chunk = vaultBridge.readChunk(fileId, chunkIndex).getOrThrow()
                            try {
                                output.write(chunk)
                                bytesWritten += chunk.size
                            } finally {
                                SafFileHandler.secureZeroize(chunk)
                            }
                            reportProgress()
                        }
                    } else {
                        val data = vaultBridge.readFile(fileId).getOrThrow()
                        try {
                            output.write(data)
                            bytesWritten = data.size.toLong()
                        } finally {
                            SafFileHandler.secureZeroize(data)
                        }
                    }
                    if (!VaultEngine.getInstance(ctx).isVaultExportCurrent(path, token)) {
                        throw IOException("Vault changed during export")
                    }
                    if (bytesWritten != totalBytes) {
                        throw IllegalStateException("Export size mismatch")
                    }
                    output.flush()
                }
            }
            reportProgress(isComplete = true)
            SecureLog.d("VaultPlugin", "exportFileToUri: export completed")
            true
        } catch (e: Exception) {
            reportProgress(error = "Export failed")
            withContext(Dispatchers.IO) {
                created?.let { runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, it.uri) } }
            }
            SecureLog.e("VaultPlugin", "exportFileToUri: export failed: ${e.javaClass.simpleName}")
            false
        }
    }

    private fun hasSupportedVaultMagic(magic: ByteArray): Boolean {
        val marker = String(magic, Charsets.US_ASCII)
        return marker == "VAULTL2" || marker == "VAULTv1" || marker == "VAULTJ1"
    }

    private suspend fun openImportDescriptor(document: LocalDocument): ParcelFileDescriptor {
        val resolver = activity?.contentResolver ?: throw IOException("No activity available")
        return suspendCancellableCoroutine { continuation ->
            val signal = CancellationSignal()
            val descriptor = AtomicReference<ParcelFileDescriptor?>()
            val opener = CoroutineScope(Dispatchers.IO).launch {
                try {
                    val opened = resolver.openFileDescriptor(document.uri, "r", signal)
                        ?: throw IOException("Could not open selected document")
                    descriptor.set(opened)
                    if (continuation.isActive) {
                        continuation.resumeWith(Result.success(opened))
                        descriptor.compareAndSet(opened, null)
                    } else {
                        descriptor.getAndSet(null)?.close()
                    }
                } catch (error: Throwable) {
                    descriptor.getAndSet(null)?.close()
                    if (continuation.isActive) {
                        continuation.resumeWith(Result.failure(error))
                    }
                }
            }
            continuation.invokeOnCancellation {
                signal.cancel()
                descriptor.getAndSet(null)?.close()
                opener.cancel()
            }
        }
    }

    private suspend fun readImportSource(
        descriptor: ParcelFileDescriptor,
        source: FileInputStream,
        buffer: ByteArray,
        offset: Int = 0,
        length: Int = buffer.size
    ): Int {
        val pollDescriptor = StructPollfd().apply {
            fd = descriptor.fileDescriptor
            events = (OsConstants.POLLIN or OsConstants.POLLERR or OsConstants.POLLHUP).toShort()
        }
        val ready = runInterruptible {
            Os.poll(arrayOf(pollDescriptor), VAULT_PROVIDER_IDLE_TIMEOUT_MS)
        }
        currentCoroutineContext().ensureActive()
        if (ready == 0) throw IOException("Import source timed out")
        return runInterruptible { source.read(buffer, offset, length) }
    }

    private suspend fun copyUriToFileWithSpaceReserve(
        document: LocalDocument,
        destination: File,
        reportedSize: Long,
        onProgress: suspend (Long, Long) -> Unit
    ): Long {
        return vaultImportMutex.withLock {
            withContext(Dispatchers.IO) {
                val parent = destination.parentFile ?: throw IOException("Import destination has no parent")
                if (!parent.isDirectory && !parent.mkdirs()) {
                    throw IOException("Could not create import destination")
                }
                val coroutineContext = currentCoroutineContext()
                var copied = 0L
                var lastPercent = -1
                var lastProgressAt = System.currentTimeMillis()
                val descriptor = openImportDescriptor(document)

                ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { source ->
                    FileOutputStream(destination, false).use { output ->
                        val magic = ByteArray(7)
                        var magicBytes = 0
                        while (magicBytes < magic.size) {
                            coroutineContext.ensureActive()
                            val read = readImportSource(
                                descriptor,
                                source,
                                magic,
                                magicBytes,
                                magic.size - magicBytes
                            )
                            if (read < 0) throw IOException("Unsupported vault format")
                            magicBytes += read
                        }
                        if (!hasSupportedVaultMagic(magic)) {
                            throw IOException("Unsupported vault format")
                        }
                        val headerSpace =
                            (StatFs(parent.absolutePath).availableBytes - VAULT_IMPORT_RESERVE_BYTES)
                                .coerceAtLeast(0L)
                        if (magic.size.toLong() > headerSpace) {
                            throw IOException("Import stopped to preserve 256 MiB of free storage")
                        }
                        output.write(magic)
                        copied = magic.size.toLong()

                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            coroutineContext.ensureActive()
                            val read = readImportSource(descriptor, source, buffer)
                            if (read < 0) break
                            if (read == 0) continue

                            val writableBytes =
                                (StatFs(parent.absolutePath).availableBytes - VAULT_IMPORT_RESERVE_BYTES)
                                    .coerceAtLeast(0L)
                            if (read.toLong() > writableBytes) {
                                throw IOException("Import stopped to preserve 256 MiB of free storage")
                            }

                            output.write(buffer, 0, read)
                            copied += read
                            if (reportedSize > 0) {
                                val percent = ((copied * 100) / reportedSize).toInt()
                                if (percent != lastPercent) {
                                    lastPercent = percent
                                    onProgress(copied, reportedSize)
                                }
                            } else if (System.currentTimeMillis() - lastProgressAt >= 500) {
                                lastProgressAt = System.currentTimeMillis()
                                onProgress(copied, copied)
                            }
                        }
                        output.flush()
                        output.fd.sync()
                    }
                }
                copied
            }
        }
    }
    
    private suspend fun importVaultFileFromUri(document: LocalDocument): Map<String, Any>? {
        val ctx = activity ?: return null
        val vaultEngine = VaultEngine.getInstance(ctx)
        val totalBytes = safFileHandler.getFileSize(document)
        var bytesCopied = 0L
        
        SecureLog.d("VaultPlugin", "importVaultFileFromUri: starting, totalBytes=$totalBytes")
        
        if (!securityManager.isEnvironmentSecure()) {
            SecureLog.e("VaultPlugin", "importVaultFileFromUri: environment not secure")
            return null
        }
        
        // SECURITY: Declare tempFile outside try for cleanup in catch
        val tempFile = vaultRegistry.createImportTempFile()
        var imported = false
        
        // Helper to emit progress on main thread
        suspend fun emitProgress(bytes: Long, total: Long, complete: Boolean = false, err: String? = null) {
            withContext(Dispatchers.Main) {
                emitTransferProgress("import_vault", bytes, total, complete, err)
            }
        }
        
        return try {
            emitProgress(bytesCopied, totalBytes)
            bytesCopied = copyUriToFileWithSpaceReserve(document, tempFile, totalBytes) { copied, total ->
                emitProgress(copied, total)
            }
            
            // After copy, we know the actual size
            val actualSize = tempFile.length()
            SecureLog.d("VaultPlugin", "importVaultFileFromUri: copy complete, actualSize=$actualSize")
            
            val kdfInfo = vaultEngine.inspectVaultKdfInfo(tempFile.absolutePath)
                .getOrElse {
                    SecureLog.e("VaultPlugin", "importVaultFileFromUri: invalid KDF metadata")
                    vaultEngine.secureWipeFile(tempFile.absolutePath)
                    return null
                }
            
            if (kdfInfo["retirementPending"] == true) {
                throw VaultException(
                    "Backup metadata is inconsistent. Reopen the original vault and export a fresh backup.",
                    VaultEngine.VAULT_ERR_STATE_MISMATCH
                )
            }
            val metadata = vaultRegistry.addImportedVault(tempFile.absolutePath)
            if (metadata == null) {
                SecureLog.e("VaultPlugin", "importVaultFileFromUri: failed to create registry entry")
                vaultEngine.secureWipeFile(tempFile.absolutePath)
                return null
            }
            imported = true
            val finalSize = metadata.sizeBytes
            emitProgress(finalSize, finalSize, complete = true)
            
            SecureLog.d("VaultPlugin", "importVaultFileFromUri: success, vaultId=${metadata.id}, size=$finalSize")
            mutableMapOf<String, Any>(
                "id" to metadata.id,
                "filename" to metadata.filename,
                "createdAt" to metadata.createdAt,
                "sizeBytes" to finalSize
            ).apply { putAll(kdfInfo) }
        } catch (e: Exception) {
            SecureLog.e("VaultPlugin", "Import vault file failed")
            if (e is CancellationException) {
                if (!imported) runCatching { vaultEngine.secureWipeFile(tempFile.absolutePath) }
                throw e
            }
            // SECURITY: Clean up temp file on exception
            if (!imported) runCatching { vaultEngine.secureWipeFile(tempFile.absolutePath) }
            emitProgress(bytesCopied, totalBytes, err = "Import failed")
            if (e is VaultException) throw e
            null
        }
    }
    
    // Video handling methods
    
    private fun handleOpenVideo(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        val chunkCount = call.argument<Int>("chunkCount")
        val durationMs = call.argument<Number>("durationMs")?.toLong() ?: 0L
        val width = call.argument<Number>("width")?.toInt() ?: 0
        val height = call.argument<Number>("height")?.toInt() ?: 0
        val size = call.argument<Number>("size")?.toLong() ?: 0L
        
        if (fileIdList == null || chunkCount == null) {
            result.error("INVALID_ARGUMENT", "fileId and chunkCount required", null)
            return
        }
        
        val fileId = fileIdList.map { it.toByte() }.toByteArray()
        
        // Create texture entry for video rendering
        val textureEntry = textureRegistry?.createSurfaceTexture()
        if (textureEntry == null) {
            result.error("TEXTURE_ERROR", "Failed to create texture", null)
            return
        }
        
        val surfaceTexture = textureEntry.surfaceTexture()
        val initialWidth = if (width > 0) width else 1920
        val initialHeight = if (height > 0) height else 1080
        surfaceTexture.setDefaultBufferSize(initialWidth, initialHeight)
        val surface = Surface(surfaceTexture)
        
        scope.launch {
            when (val openResult = videoPlayerManager.openVideo(
                fileId, surface, chunkCount, durationMs, width, height, size
            )) {
                is VideoOpenResult.Success -> {
                    val actualWidth = openResult.width
                    val actualHeight = openResult.height
                    
                    // Set SurfaceTexture buffer size to match actual video dimensions
                    // This must be done to ensure correct aspect ratio rendering
                    val bufferWidth = if (actualWidth > 0) actualWidth else 1920
                    val bufferHeight = if (actualHeight > 0) actualHeight else 1080
                    surfaceTexture.setDefaultBufferSize(bufferWidth, bufferHeight)

                    videoTextures[openResult.handle] = textureEntry
                    videoSurfaces[openResult.handle] = surface
                    videoPlayerManager.setOnPrepared(openResult.handle) { preparedWidth, preparedHeight, _ ->
                        val finalWidth = if (preparedWidth > 0) preparedWidth else bufferWidth
                        val finalHeight = if (preparedHeight > 0) preparedHeight else bufferHeight
                        surfaceTexture.setDefaultBufferSize(finalWidth, finalHeight)
                    }
                    
                    result.success(mapOf(
                        "handle" to openResult.handle,
                        "textureId" to textureEntry.id(),
                        "width" to actualWidth,
                        "height" to actualHeight,
                        "durationMs" to openResult.durationMs
                    ))
                }
                is VideoOpenResult.Error -> {
                    textureEntry.release()
                    surface.release()
                    result.error("OPEN_FAILED", openResult.message, null)
                }
            }
        }
    }
    
    private fun handlePlayVideo(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        val success = videoPlayerManager.play(handle)
        result.success(success)
    }
    
    private fun handlePauseVideo(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        val success = videoPlayerManager.pause(handle)
        result.success(success)
    }
    
    private fun handleSeekVideo(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        // Handle both Int and Long from Flutter (Dart int can be either)
        val positionMs: Long? = when (val pos = call.argument<Any>("positionMs")) {
            is Long -> pos
            is Int -> pos.toLong()
            is Number -> pos.toLong()
            else -> null
        }
        
        if (handle == null || positionMs == null) {
            result.error("INVALID_ARGUMENT", "handle and positionMs required", null)
            return
        }
        
        val success = videoPlayerManager.seek(handle, positionMs)
        result.success(success)
    }
    
    private fun handleGetVideoPosition(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        result.success(videoPlayerManager.getPosition(handle))
    }
    
    private fun handleGetVideoDuration(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        result.success(videoPlayerManager.getDuration(handle))
    }
    
    private fun handleIsVideoPlaying(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        result.success(videoPlayerManager.isPlaying(handle))
    }
    
    private fun handleCloseVideo(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        
        videoPlayerManager.setOnPrepared(handle, null)
        val success = videoPlayerManager.close(handle)
        videoSurfaces.remove(handle)?.release()
        videoTextures.remove(handle)?.release()
        result.success(success)
    }

    // Audio handling methods

    private fun handleOpenAudio(call: MethodCall, result: MethodChannel.Result) {
        val fileIdList = call.argument<List<Int>>("fileId")
        if (fileIdList == null) {
            result.error("INVALID_ARGUMENT", "fileId required", null)
            return
        }
        val fileId = fileIdList.map { it.toByte() }.toByteArray()

        scope.launch {
            when (val openResult = audioPlayerManager.openAudio(fileId)) {
                is AudioOpenResult.Success -> {
                    result.success(
                        mapOf(
                            "handle" to openResult.handle,
                            "durationMs" to openResult.durationMs
                        )
                    )
                }
                is AudioOpenResult.Error -> {
                    result.error("OPEN_FAILED", openResult.message, null)
                }
            }
        }
    }

    private fun handlePlayAudio(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.play(handle))
    }

    private fun handlePauseAudio(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.pause(handle))
    }

    private fun handleSeekAudio(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        val positionMs = call.argument<Number>("positionMs")?.toLong()
        if (handle == null || positionMs == null) {
            result.error("INVALID_ARGUMENT", "handle and positionMs required", null)
            return
        }
        result.success(audioPlayerManager.seek(handle, positionMs))
    }

    private fun handleGetAudioPosition(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.getPosition(handle))
    }

    private fun handleGetAudioDuration(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.getDuration(handle))
    }

    private fun handleIsAudioPlaying(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.isPlaying(handle))
    }

    private fun handleCloseAudio(call: MethodCall, result: MethodChannel.Result) {
        val handle = call.argument<Int>("handle")
        if (handle == null) {
            result.error("INVALID_ARGUMENT", "handle required", null)
            return
        }
        result.success(audioPlayerManager.close(handle))
    }

    // Security methods
    
    private fun handleEnableSecureWindow(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        
        currentActivity.runOnUiThread {
            currentActivity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
        result.success(true)
    }
    
    private fun handleDisableSecureWindow(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        
        currentActivity.runOnUiThread {
            currentActivity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        result.success(true)
    }
    
    private fun handleScanForPlaintext(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        
        scope.launch {
            val findings = PlaintextScanner.scanForPlaintext(currentActivity.applicationContext)
            result.success(findings.map { mapOf("path" to it.path, "reason" to it.reason) })
        }
    }

    private fun handleExportVault(result: MethodChannel.Result) {
        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        if (!securityManager.isEnvironmentSecure()) {
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        
        // For multi-vault: check if vault is currently open and use that path
        // Otherwise fall back to legacy single-vault path
        val vaultEngine = VaultEngine.getInstance(currentActivity)
        val vaultPath = if (vaultEngine.isOpen()) {
            // Use the currently open vault path
            vaultEngine.getCurrentVaultPath() ?: vaultEngine.getVaultPath()
        } else {
            vaultEngine.getVaultPath()
        }
        
        if (!java.io.File(vaultPath).exists()) {
            result.error("NO_VAULT", "No vault to export (path: $vaultPath)", null)
            return
        }
        requestVaultExport(currentActivity, vaultPath, result)
    }

    private fun requestVaultExport(host: Activity, path: String, result: MethodChannel.Result) {
        if (host !is FragmentActivity || pendingExport != null || pendingPicker != null) {
            result.error("EXPORT_UNAVAILABLE", "Cannot start vault export", null)
            return
        }
        val engine = VaultEngine.getInstance(host)
        val token = engine.beginVaultExport(path).getOrNull()
        if (token == null) {
            result.error("EXPORT_FAILED", "Could not verify vault", null)
            return
        }
        val export = VaultExport(path, token)
        pendingExport = export
        fun cancel() {
            if (pendingExport !== export) return
            pendingExport = null
            result.success(false)
        }
        secureKeyManager.authenticateWithBiometric(
            activity = host,
            forExport = true,
            onError = { cancel() },
            onSuccess = {
                if (pendingExport !== export || activity !== host || host.isFinishing ||
                    host.isDestroyed || !engine.isVaultExportCurrent(path, token)) {
                    cancel()
                } else {
                    pendingExport = null
                    launchPicker(EXPORT_VAULT_REQUEST, LocalPicker.EXPORT, result, false) { folder ->
                        copyVaultToUri(folder, export)
                    }
                }
            }
        )
    }

    private fun handleImportVault(result: MethodChannel.Result) {
        if (!securityManager.isEnvironmentSecure()) {
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        launchPicker(IMPORT_VAULT_REQUEST, LocalPicker.FILE, result, false) { document ->
            val restored = withContext(Dispatchers.IO) { importVaultFileFromUri(document) != null }
            if (restored) vaultBridge.closeVault()
            restored
        }
    }

    private suspend fun copyVaultToUri(folder: LocalDocument, export: VaultExport): Boolean {
        val ctx = activity ?: return false
        var created: LocalDocument? = null
        val vaultEngine = VaultEngine.getInstance(ctx)
        val vaultPath = export.path
        val exportToken = export.token
        if (!withContext(Dispatchers.IO) { vaultEngine.isVaultExportCurrent(vaultPath, exportToken) }) {
            return false
        }
        val snapshot = File(ctx.cacheDir, "vault_export_${java.util.UUID.randomUUID()}.tmp")
        var totalBytes = 0L
        var bytesCopied = 0L
        var lastPercent = -1

        return try {
            withContext(Dispatchers.IO) {
                vaultEngine.cleanSnapshot(vaultPath, exportToken, snapshot)
            }
            totalBytes = snapshot.length()
            emitTransferProgress("export_vault", bytesCopied, totalBytes)
            val copied = withContext(Dispatchers.IO) {
                FileInputStream(snapshot).use { input ->
                    val file = folder.createFile(ctx.contentResolver, "application/octet-stream", "vault_export.dat")
                    created = file
                    ctx.contentResolver.openOutputStream(file.uri)?.use { output ->
                        val buffer = ByteArray(64 * 1024)
                        var read = input.read(buffer)
                        while (read > 0) {
                            output.write(buffer, 0, read)
                            bytesCopied += read.toLong()
                            if (totalBytes > 0) {
                                val percent = ((bytesCopied * 100) / totalBytes).toInt()
                                if (percent != lastPercent) {
                                    lastPercent = percent
                                    withContext(Dispatchers.Main) {
                                        emitTransferProgress(
                                            "export_vault",
                                            bytesCopied,
                                            totalBytes
                                        )
                                    }
                                }
                            }
                            read = input.read(buffer)
                        }
                        output.flush()
                        true
                    } ?: false
                }
            }
            val valid = copied && bytesCopied == totalBytes && withContext(Dispatchers.IO) {
                vaultEngine.isVaultExportCurrent(vaultPath, exportToken)
            }
            if (!valid) {
                withContext(Dispatchers.IO) {
                    created?.let { runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, it.uri) } }
                }
                emitTransferProgress(
                    "export_vault",
                    bytesCopied,
                    totalBytes,
                    error = "Vault changed during export"
                )
                return false
            }
            emitTransferProgress("export_vault", totalBytes, totalBytes, isComplete = true)
            true
        } catch (e: Exception) {
            withContext(Dispatchers.IO) {
                created?.let { runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, it.uri) } }
            }
            emitTransferProgress("export_vault", bytesCopied, totalBytes, error = "Export failed")
            if (e is VaultException || e is CancellationException) throw e
            false
        } finally {
            snapshot.delete()
            File(snapshot.path + ".tmp").delete()
        }
    }

    private fun emitTransferProgress(
        operation: String,
        bytesProcessed: Long,
        totalBytes: Long,
        isComplete: Boolean = false,
        error: String? = null
    ) {
        val percent = if (totalBytes > 0) {
            (bytesProcessed.toDouble() / totalBytes.toDouble()) * 100.0
        } else {
            0.0
        }
        transferProgressSink?.success(
            mapOf(
                "operation" to operation,
                "bytesProcessed" to bytesProcessed,
                "totalBytes" to totalBytes,
                "percent" to percent,
                "isComplete" to isComplete,
                "error" to error
            )
        )
    }

    private fun emitImportProgress(
        importId: ByteArray,
        bytesWritten: Long,
        totalBytes: Long,
        chunksCompleted: Int,
        totalChunks: Int,
        isComplete: Boolean = false,
        sessionId: Long? = null,
        error: String? = null
    ) {
        val percentage = if (totalBytes > 0) {
            (bytesWritten.toDouble() / totalBytes.toDouble()) * 100.0
        } else {
            0.0
        }
        importProgressSink?.success(
            mapOf(
                "importId" to importId.toList(),
                "bytesWritten" to bytesWritten,
                "totalBytes" to totalBytes,
                "chunksCompleted" to chunksCompleted,
                "totalChunks" to totalChunks,
                "percentage" to percentage,
                "isComplete" to isComplete,
                "sessionId" to sessionId,
                "error" to error
            )
        )
    }

    private fun handleVerifyPassword(call: MethodCall, result: MethodChannel.Result) {
        val password = passwordBytes(call, "password", result) ?: return
        if (!securityManager.isEnvironmentSecure()) {
            VaultEngine.secureZeroize(password)
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        val vaultPath = vaultBridge.getCurrentVaultPath()
        if (vaultPath == null || !vaultBridge.isVaultOpen()) {
            VaultEngine.secureZeroize(password)
            result.error("VAULT_LOCKED", "Vault must be unlocked", null)
            return
        }

        launchPasswordCheck(result, password, path = vaultPath) { limiterVaultId ->
            try {
                vaultBridge.verifyPassword(password).fold(
                    onSuccess = { verified ->
                        if (verified) {
                            passwordRateLimiter.recordSuccess(limiterVaultId)
                            result.success(true)
                        } else {
                            reportAuthFailure(limiterVaultId, result)
                        }
                    },
                    onFailure = { error ->
                        reportVaultFailure(error, result, "VERIFY_FAILED")
                    }
                )
            } catch (e: Exception) {
                reportVaultFailure(e, result, "VERIFY_FAILED")
            }
        }
    }

    private fun handleChangePassword(call: MethodCall, result: MethodChannel.Result) {
        val currentPassword = passwordBytes(call, "currentPassword", result) ?: return
        val newPassword = passwordBytes(call, "newPassword", result, newCredential = true)
        if (newPassword == null) {
            VaultEngine.secureZeroize(currentPassword)
            return
        }
        if (!securityManager.isEnvironmentSecure()) {
            VaultEngine.secureZeroize(currentPassword)
            VaultEngine.secureZeroize(newPassword)
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        val vaultPath = vaultBridge.getCurrentVaultPath()
        if (vaultPath == null || !vaultBridge.isVaultOpen()) {
            VaultEngine.secureZeroize(currentPassword)
            VaultEngine.secureZeroize(newPassword)
            result.error("VAULT_LOCKED", "Vault must be unlocked", null)
            return
        }

        launchPasswordCheck(result, currentPassword, newPassword, path = vaultPath) { limiterVaultId ->
            try {
                vaultBridge.changePassword(currentPassword, newPassword).fold(
                    onSuccess = {
                        passwordRateLimiter.recordSuccess(limiterVaultId)
                        result.success(true)
                    },
                    onFailure = { error ->
                        if (error is VaultException &&
                            error.errorCode == VaultEngine.VAULT_ERR_RETIREMENT_PENDING) {
                            passwordRateLimiter.recordSuccess(limiterVaultId)
                            result.error(
                                "PASSWORD_CHANGED_CLEANUP_PENDING",
                                "Password changed. Reopen with the new password to finish local verification.",
                                null
                            )
                        } else if (error is VaultException && error.isAuthError()) {
                            reportAuthFailure(limiterVaultId, result)
                        } else {
                            reportVaultFailure(error, result, "CHANGE_FAILED")
                        }
                    }
                )
            } catch (e: Exception) {
                reportVaultFailure(e, result, "CHANGE_FAILED")
            }
        }
    }

    // ========== Multi-Vault Methods ==========

    private fun handleListVaults(result: MethodChannel.Result) {
        val vaults = vaultRegistry.listVaults()
        result.success(vaults.map { vault ->
            mapOf(
                "id" to vault.id,
                "filename" to vault.filename,
                "createdAt" to vault.createdAt,
                "sizeBytes" to vault.sizeBytes
            )
        })
    }

    private fun handleCreateVaultWithTitle(call: MethodCall, result: MethodChannel.Result) {
        val title = call.argument<String>("title")
        val password = passwordBytes(call, "password", result, newCredential = true) ?: return
        if (title == null) {
            VaultEngine.secureZeroize(password)
            result.error("INVALID_ARGUMENT", "title required", null)
            return
        }
        if (!vaultRegistry.canAddVault()) {
            VaultEngine.secureZeroize(password)
            result.error("MAX_VAULTS", "Maximum 25 vaults allowed", null)
            return
        }
        
        // Security check
        if (!securityManager.isEnvironmentSecure()) {
            VaultEngine.secureZeroize(password)
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        
        val currentActivity = activity
        if (currentActivity == null) {
            VaultEngine.secureZeroize(password)
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }

        launchPasswordCheck(result, password) {
            try {
                val choice = chooseCreationProfile(result) ?: return@launchPasswordCheck
                // Create vault entry in registry
                val entry = vaultRegistry.createVaultEntry()
                if (entry == null) {
                    result.error("REGISTRY_FAILED", "Failed to create vault entry in registry", null)
                    return@launchPasswordCheck
                }
                
                val (vaultId, vaultPath) = entry
                
                // Create vault at path
                val createResult = vaultBridge.createVaultAtPath(vaultPath, password, choice.selected)
                
                if (createResult.isSuccess) {
                    choice.declined?.let { kdfPrompt.rememberDecline(vaultPath, it) }
                    // Store encrypted title in vault
                    // Use type 1 (TEXT) for title metadata
                    val titleData = title.toByteArray(Charsets.UTF_8)
                    val openResult = vaultBridge.openVaultAtPath(vaultPath, password)
                    
                    if (openResult.isSuccess) {
                        val importResult = try {
                            vaultBridge.importFile(titleData, 1, "__vault_title__", "text/plain")
                        } finally {
                            VaultEngine.secureZeroize(titleData)
                        }
                        if (importResult.isFailure) {
                            SecureLog.e("VaultPlugin", "Failed to save title")
                        } else {
                            SecureLog.i("VaultPlugin", "Title saved")
                        }
                        vaultBridge.closeVault()
                    } else {
                        VaultEngine.secureZeroize(titleData)
                        SecureLog.e("VaultPlugin", "Failed to open vault for title: ${openResult.exceptionOrNull()?.message}")
                        // Vault was created but we couldn't save title - still return success
                        // Title will just be empty
                    }
                    
                    val metadata = vaultRegistry.getVault(vaultId)
                    val vaultFile = java.io.File(vaultPath)
                    result.success(mapOf(
                        "id" to vaultId,
                        "filename" to (metadata?.filename ?: ""),
                        "createdAt" to (metadata?.createdAt ?: System.currentTimeMillis()),
                        "sizeBytes" to vaultFile.length()
                    ))
                } else {
                    vaultRegistry.deleteVault(vaultId)
                    reportVaultFailure(createResult.exceptionOrNull() ?: Exception("Vault creation failed"), result, "CREATE_FAILED")
                }
            } catch (e: Exception) {
                reportVaultFailure(e, result, "CREATE_FAILED")
            }
        }
    }

    private fun handleImportVaultWithTitle(call: MethodCall, result: MethodChannel.Result) {
        val title = call.argument<String>("title")
        
        if (title == null) {
            result.error("INVALID_ARGUMENT", "title required", null)
            return
        }
        if (!vaultRegistry.canAddVault()) {
            result.error("MAX_VAULTS", "Maximum 25 vaults allowed", null)
            return
        }

        launchPicker(IMPORT_VAULT_WITH_TITLE_REQUEST, LocalPicker.FILE, result) { document ->
            withContext(Dispatchers.IO) { importVaultFileFromUri(document) }
        }
    }

    private fun handleImportVaultFile(result: MethodChannel.Result) {
        if (!vaultRegistry.canAddVault()) {
            result.error("MAX_VAULTS", "Maximum 25 vaults allowed", null)
            return
        }
        launchPicker(IMPORT_VAULT_FILE_REQUEST, LocalPicker.FILE, result) { document ->
            withContext(Dispatchers.IO) { importVaultFileFromUri(document) }
        }
    }

    private fun handlePickVaultFile(result: MethodChannel.Result) {
        if (!vaultRegistry.canAddVault()) {
            result.error("MAX_VAULTS", "Maximum 25 vaults allowed", null)
            return
        }
        launchPicker(PICK_VAULT_FILE_REQUEST, LocalPicker.FILE, result) { document ->
            document.uri.toString()
        }
    }

    // 2-step import: Step 2 - Import from URI (with progress)
    private fun handleImportVaultFromUri(call: MethodCall, result: MethodChannel.Result) {
        val document = localImport(call, result) ?: return

        if (!vaultRegistry.canAddVault()) {
            result.error("MAX_VAULTS", "Maximum 25 vaults allowed", null)
            return
        }

        scope.launch {
            // Run I/O operations on IO dispatcher to avoid ANR
            val importResult = try {
                withContext(Dispatchers.IO) { importVaultFileFromUri(document) }
            } catch (e: VaultException) {
                reportVaultFailure(e, result, "IMPORT_FAILED")
                return@launch
            }
            if (importResult != null) {
                result.success(importResult)
            } else {
                result.error(
                    "IMPORT_FAILED",
                    "Vault file is invalid, corrupted, or could not be read",
                    null
                )
            }
        }
    }

    private fun handleGetVaultTitle(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        val password = passwordBytes(call, "password", result) ?: return
        if (vaultId == null) {
            VaultEngine.secureZeroize(password)
            result.error("INVALID_ARGUMENT", "vaultId required", null)
            return
        }

        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            VaultEngine.secureZeroize(password)
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        launchPasswordCheck(result, password, path = vaultPath, registryId = vaultId) { limiterVaultId ->
            var closeWhenDone = false
            try {
                // Check if the requested vault is already open
                val isAlreadyOpen = vaultBridge.isVaultOpen() &&
                    vaultBridge.getCurrentVaultPath() == vaultPath
                
                if (isAlreadyOpen) {
                    val verified = vaultBridge.verifyPassword(password).getOrElse { error ->
                        reportVaultFailure(error, result, "READ_FAILED")
                        return@launchPasswordCheck
                    }
                    if (!verified) {
                        reportAuthFailure(limiterVaultId, result)
                        return@launchPasswordCheck
                    }
                } else {
                    // Close any currently open vault first
                    if (vaultBridge.isVaultOpen()) {
                        vaultBridge.closeVault()
                    }
                    
                    val openResult = vaultBridge.openVaultAtPath(vaultPath, password)
                    if (openResult.isFailure) {
                        val error = openResult.exceptionOrNull()!!
                        if (error is VaultException && error.isAuthError()) {
                            reportAuthFailure(limiterVaultId, result)
                        } else {
                            reportVaultFailure(error, result, "READ_FAILED")
                        }
                        return@launchPasswordCheck
                    }
                    closeWhenDone = true
                }
                passwordRateLimiter.recordSuccess(limiterVaultId)
                
                // Find the title file
                val files = vaultBridge.listFiles().getOrNull()
                val titleEntry = files?.find { it.name == "__vault_title__" }
                    ?: files?.find { it.name == "__vault_title__.tmp" }
                
                val title = if (titleEntry != null) {
                    val titleData = vaultBridge.readFile(titleEntry.fileId).getOrNull()
                    try {
                        titleData?.toString(Charsets.UTF_8) ?: ""
                    } finally {
                        VaultEngine.secureZeroize(titleData)
                    }
                } else {
                    // No title entry = legacy vault, return empty string (not error)
                    ""
                }
                
                result.success(title)
            } catch (e: Exception) {
                result.error("READ_FAILED", e.message, null)
            } finally {
                if (closeWhenDone) vaultBridge.closeVault()
            }
        }
    }

    private fun handleSetVaultTitle(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        val password = passwordBytes(call, "password", result) ?: return
        val newTitle = call.argument<String>("newTitle")
        
        if (vaultId == null || newTitle == null) {
            VaultEngine.secureZeroize(password)
            result.error("INVALID_ARGUMENT", "vaultId and newTitle required", null)
            return
        }

        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            VaultEngine.secureZeroize(password)
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        launchPasswordCheck(result, password, path = vaultPath, registryId = vaultId) { limiterVaultId ->
            var closeWhenDone = false
            try {
                // Check if the requested vault is already open
                val isAlreadyOpen = vaultBridge.isVaultOpen() &&
                    vaultBridge.getCurrentVaultPath() == vaultPath
                
                if (isAlreadyOpen) {
                    val verified = vaultBridge.verifyPassword(password).getOrElse { error ->
                        reportVaultFailure(error, result, "UPDATE_FAILED")
                        return@launchPasswordCheck
                    }
                    if (!verified) {
                        reportAuthFailure(limiterVaultId, result)
                        return@launchPasswordCheck
                    }
                } else {
                    // Close any currently open vault first
                    if (vaultBridge.isVaultOpen()) {
                        vaultBridge.closeVault()
                    }
                    
                    val openResult = vaultBridge.openVaultAtPath(vaultPath, password)
                    if (openResult.isFailure) {
                        SecureLog.e("VaultPlugin", "Failed to open vault for title update")
                        val error = openResult.exceptionOrNull()!!
                        if (error is VaultException && error.isAuthError()) {
                            reportAuthFailure(limiterVaultId, result)
                        } else {
                            reportVaultFailure(error, result, "UPDATE_FAILED")
                        }
                        return@launchPasswordCheck
                    }
                    closeWhenDone = true
                }
                passwordRateLimiter.recordSuccess(limiterVaultId)
                
                val files = vaultBridge.listFiles().getOrThrow()
                var titleEntry = files.find { it.name == "__vault_title__" }
                val pendingTitle = files.find { it.name == "__vault_title__.tmp" }
                if (titleEntry == null && pendingTitle != null) {
                    if (vaultBridge.renameFile(pendingTitle.fileId, "__vault_title__").isFailure) {
                        result.error("UPDATE_FAILED", "Failed to recover pending title", null)
                        return@launchPasswordCheck
                    }
                    titleEntry = pendingTitle
                } else if (pendingTitle != null &&
                    vaultBridge.deleteFile(pendingTitle.fileId).isFailure) {
                    result.error("UPDATE_FAILED", "Failed to remove stale title update", null)
                    return@launchPasswordCheck
                }

                val titleData = newTitle.toByteArray(Charsets.UTF_8)
                val importResult = try {
                    vaultBridge.importFile(titleData, 1, "__vault_title__.tmp", "text/plain")
                } finally {
                    VaultEngine.secureZeroize(titleData)
                }
                if (importResult.isFailure) {
                    result.error("UPDATE_FAILED", "Failed to save new title", null)
                    return@launchPasswordCheck
                }

                if (titleEntry != null && vaultBridge.deleteFile(titleEntry.fileId).isFailure) {
                    result.error("UPDATE_FAILED", "Failed to replace old title", null)
                    return@launchPasswordCheck
                }

                val tempId = importResult.getOrThrow()
                if (vaultBridge.renameFile(tempId, "__vault_title__").isFailure) {
                    result.error("UPDATE_FAILED", "Failed to commit new title", null)
                    return@launchPasswordCheck
                }
                
                result.success(true)
            } catch (e: Exception) {
                result.error("UPDATE_FAILED", e.message, null)
            } finally {
                if (closeWhenDone) vaultBridge.closeVault()
            }
        }
    }

    private fun handleDeleteVaultById(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        val password = passwordBytes(call, "password", result) ?: return
        if (vaultId == null) {
            VaultEngine.secureZeroize(password)
            result.error("INVALID_ARGUMENT", "vaultId required", null)
            return
        }
        if (!securityManager.isEnvironmentSecure()) {
            VaultEngine.secureZeroize(password)
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            VaultEngine.secureZeroize(password)
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        launchPasswordCheck(result, password, path = vaultPath, registryId = vaultId) { limiterVaultId ->
            try {
                if (vaultBridge.isVaultOpen()) vaultBridge.closeVault()
                val openResult = vaultBridge.openVaultAtPath(vaultPath, password)
                if (vaultBridge.isVaultOpen()) vaultBridge.closeVault()
                if (openResult.isFailure) {
                    val error = openResult.exceptionOrNull()!!
                    if (error is VaultException && error.isAuthError()) {
                        reportAuthFailure(limiterVaultId, result)
                    } else {
                        reportVaultFailure(error, result, "DELETE_FAILED")
                    }
                    return@launchPasswordCheck
                }
                passwordRateLimiter.recordSuccess(limiterVaultId)
                val success = withContext(Dispatchers.IO) { vaultRegistry.deleteVault(vaultId) }
                if (success) {
                    passwordRateLimiter.recordSuccess(File(vaultPath).name)
                    passwordRateLimiter.recordSuccess(vaultId)
                }
                result.success(success)
            } catch (e: Exception) {
                reportVaultFailure(e, result, "DELETE_FAILED")
            }
        }
    }

    private suspend fun verifyOwnerForForceDelete(
        host: FragmentActivity,
        method: SecureKeyManager.ForceDeleteAuthMethod
    ): Pair<String, String>? {
        return when (method) {
            SecureKeyManager.ForceDeleteAuthMethod.NONE -> null
            SecureKeyManager.ForceDeleteAuthMethod.BIOMETRIC_STRONG -> {
                suspendCancellableCoroutine { continuation ->
                    secureKeyManager.authenticateForForceDelete(
                        activity = host,
                        method = method,
                        onSuccess = {
                            if (continuation.isActive) continuation.resumeWith(Result.success(null))
                        },
                        onError = { code, message ->
                            if (continuation.isActive) {
                                continuation.resumeWith(Result.success(code to message))
                            }
                        }
                    )
                }
            }
            SecureKeyManager.ForceDeleteAuthMethod.DEVICE_CREDENTIAL -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    suspendCancellableCoroutine { continuation ->
                        secureKeyManager.authenticateForForceDelete(
                            activity = host,
                            method = method,
                            onSuccess = {
                                if (continuation.isActive) continuation.resumeWith(Result.success(null))
                            },
                            onError = { code, message ->
                                if (continuation.isActive) {
                                    continuation.resumeWith(Result.success(code to message))
                                }
                            }
                        )
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val keyguard = host.getSystemService(android.content.Context.KEYGUARD_SERVICE) as? KeyguardManager
                    @Suppress("DEPRECATION")
                    val intent = keyguard?.createConfirmDeviceCredentialIntent(
                        "Force Delete Vault",
                        "Confirm with your device PIN, pattern, or password"
                    ) ?: return "AUTH_FAILED" to "Device screen lock verification unavailable."
                    val deferred = CompletableDeferred<Boolean>()
                    pendingCredentialDelete = deferred
                    try {
                        @Suppress("DEPRECATION")
                        host.startActivityForResult(intent, CONFIRM_CREDENTIAL_DELETE_REQUEST)
                        if (deferred.await()) null else "CANCELLED" to "Force delete cancelled."
                    } catch (e: Exception) {
                        SecureLog.e("VaultPlugin", "Device credential prompt failed: ${e.javaClass.simpleName}")
                        "AUTH_FAILED" to "Device screen lock verification unavailable."
                    } finally {
                        if (pendingCredentialDelete === deferred) pendingCredentialDelete = null
                    }
                }
            }
        }
    }

    private fun handleForceDeleteVaultById(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        if (vaultId == null) {
            result.error("INVALID_ARGUMENT", "vaultId required", null)
            return
        }
        if (!securityManager.isEnvironmentSecure()) {
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        val host = activity as? FragmentActivity
        if (host == null || !KdfPrompt.inForeground(host)) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        scope.launch {
            val accepted = passwordRateLimiter.tryAttempt {
                try {
                    val method = secureKeyManager.forceDeleteAuthMethod()
                    val failure = verifyOwnerForForceDelete(host, method)
                    if (failure != null) {
                        result.error(failure.first, failure.second, null)
                        return@tryAttempt
                    }
                    if (!securityManager.isEnvironmentSecure()) {
                        result.error("ENV_BLOCKED", "Environment not supported", null)
                        return@tryAttempt
                    }
                    val activeHost = activity === host && !host.isFinishing && !host.isDestroyed
                    val foregroundOk = method == SecureKeyManager.ForceDeleteAuthMethod.DEVICE_CREDENTIAL &&
                        Build.VERSION.SDK_INT < Build.VERSION_CODES.R
                        || KdfPrompt.inForeground(host)
                    if (!activeHost || !foregroundOk) {
                        result.error("CANCELLED", "Force delete cancelled.", null)
                        return@tryAttempt
                    }
                    if (vaultBridge.isVaultOpen()) {
                        engine.interruptCopies()
                        vaultBridge.closeVault()
                    }
                    val success = withContext(Dispatchers.IO) { vaultRegistry.deleteVault(vaultId) }
                    if (success) {
                        passwordRateLimiter.recordSuccess(File(vaultPath).name)
                        passwordRateLimiter.recordSuccess(vaultId)
                    }
                    result.success(success)
                } catch (e: Exception) {
                    reportVaultFailure(e, result, "DELETE_FAILED")
                }
            }
            if (!accepted) {
                result.error("RATE_LIMITED", "Another vault operation is in progress", null)
            }
        }
    }

    private fun handleOpenVaultById(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        val password = passwordBytes(call, "password", result) ?: return
        if (vaultId == null) {
            VaultEngine.secureZeroize(password)
            result.error("INVALID_ARGUMENT", "vaultId required", null)
            return
        }

        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            VaultEngine.secureZeroize(password)
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        launchPasswordCheck(result, password, path = vaultPath, registryId = vaultId) { limiterVaultId ->
            try {
                if (vaultBridge.isVaultOpen()) vaultBridge.closeVault()
                vaultBridge.openVaultAtPath(vaultPath, password).fold(
                    onSuccess = {
                        pendingUnlock = engine.unlockSession(vaultPath)
                        result.success(true)
                    },
                    onFailure = { e ->
                        if (e is VaultException && e.isAuthError()) {
                            reportAuthFailure(limiterVaultId, result)
                        } else {
                            reportVaultFailure(e, result, "OPEN_FAILED")
                        }
                    }
                )
            } catch (e: Exception) {
                reportVaultFailure(e, result, "OPEN_FAILED")
            }
        }
    }

    private fun handleExportVaultById(call: MethodCall, result: MethodChannel.Result) {
        val vaultId = call.argument<String>("vaultId")
        
        if (vaultId == null) {
            result.error("INVALID_ARGUMENT", "vaultId required", null)
            return
        }

        val vaultPath = vaultRegistry.getVaultPath(vaultId)
        if (vaultPath == null) {
            result.error("NOT_FOUND", "Vault not found", null)
            return
        }

        val currentActivity = activity
        if (currentActivity == null) {
            result.error("NO_ACTIVITY", "No activity available", null)
            return
        }
        if (!securityManager.isEnvironmentSecure()) {
            result.error("ENV_BLOCKED", "Environment not supported", null)
            return
        }
        requestVaultExport(currentActivity, vaultPath, result)
    }
}

private class BoundedPreviewOutputStream(private val maxSize: Int) : ByteArrayOutputStream() {
    override fun write(value: Int) {
        if (count >= maxSize) throw IOException("PDF preview output exceeds limit")
        super.write(value)
    }

    override fun write(buffer: ByteArray, offset: Int, length: Int) {
        if (length > maxSize - count) throw IOException("PDF preview output exceeds limit")
        super.write(buffer, offset, length)
    }

    override fun close() {
        buf.fill(0)
        super.close()
    }
}
