import 'dart:typed_data' show BytesBuilder;
import 'package:flutter/services.dart';

/// VaultChannel - Flutter Platform Channel Bridge
///
/// This class provides the Dart interface to native Android functionality
/// via Flutter's MethodChannel. All vault operations are performed in
/// native code (Kotlin/C) for security reasons.
///
/// Key responsibilities:
/// - Vault lifecycle (create, open, close)
/// - File operations (import, read, delete, export)
/// - Security checks (environment verification, biometrics)
/// - Media playback (video/audio streaming from encrypted data)
///
/// SECURITY: All sensitive operations are delegated to native code
/// where memory can be properly locked and zeroized.
class VaultChannel {
  static const _channel = MethodChannel('com.noleak.vault');

  /// Enable wakelock to keep screen on
  static Future<void> enableWakelock() async {
    try {
      await _channel.invokeMethod('enableWakelock');
    } on PlatformException {
      // Ignore if not supported
    }
  }

  /// Disable wakelock to allow screen to turn off
  static Future<void> disableWakelock() async {
    try {
      await _channel.invokeMethod('disableWakelock');
    } on PlatformException {
      // Ignore if not supported
    }
  }

  /// Check if environment is secure (no root/tamper detected)
  static Future<bool> checkEnvironment() async {
    final result = await _channel.invokeMethod<Map>('checkEnvironment');
    return result?['ok'] == true;
  }

  static Future<int?> newPassphraseRating(Uint8List password) =>
      _channel.invokeMethod<int>('newPassphraseRating', {'password': password});

  /// Check if vault file exists
  static Future<bool> vaultExists() async {
    return await _channel.invokeMethod<bool>('vaultExists') ?? false;
  }

  /// Check if vault is currently open
  static Future<bool> isVaultOpen() async {
    return await _channel.invokeMethod<bool>('isVaultOpen') ?? false;
  }

  static Future<Map<String, dynamic>> getKdfInfo() async {
    final result = await _channel.invokeMethod<Map>('getKdfInfo');
    return Map<String, dynamic>.from(result ?? const {});
  }

  /// Create a new vault with passphrase
  static Future<void> createVault(Uint8List passphrase) async {
    await _channel.invokeMethod('createVault', {'passphrase': passphrase});
  }

  /// Open vault with passphrase
  static Future<void> openVault(Uint8List passphrase) async {
    await _channel.invokeMethod('openVault', {'passphrase': passphrase});
  }

  /// Close the vault
  static Future<void> closeVault() async {
    await _channel.invokeMethod('closeVault');
  }

  /// Pick a file using SAF
  static Future<Map<String, dynamic>?> pickFile() async {
    final result = await _channel.invokeMethod<Map>('pickFile');
    if (result == null) return null;
    return Map<String, dynamic>.from(result);
  }

  /// Pick a folder using SAF
  static Future<Map<String, dynamic>?> pickFolder() async {
    final result = await _channel.invokeMethod<Map>('pickFolder');
    if (result == null) return null;
    return Map<String, dynamic>.from(result);
  }

  /// Import a file into the vault
  static Future<Map<String, dynamic>> importFile(String uri,
      {int? sessionId}) async {
    final result = await _channel.invokeMethod<Map>('importFile', {
      'uri': uri,
      'sessionId': sessionId,
    });
    return Map<String, dynamic>.from(result!);
  }

  /// Import a folder (nested) into the vault
  static Future<Map<String, dynamic>> importFolder(
    String uri, {
    int? sessionId,
  }) async {
    final result = await _channel.invokeMethod<Map>('importFolder', {
      'uri': uri,
      'sessionId': sessionId,
    });
    if (result == null) return {};
    return Map<String, dynamic>.from(result);
  }

  /// Import in-memory data (used for system metadata like folder map)
  static Future<List<int>> importBytes({
    required Uint8List data,
    required String name,
    String? mime,
    int type = 1,
  }) async {
    final result = await _channel.invokeMethod<List>('importBytes', {
      'data': data,
      'name': name,
      'mime': mime,
      'type': type,
    });
    return (result ?? <int>[]).cast<int>();
  }

  /// Read a file from the vault
  static Future<Uint8List> readFile(List<int> fileId) async {
    final result =
        await _channel.invokeMethod<Uint8List>('readFile', {'fileId': fileId});
    return result!;
  }

  /// Read text preview from vault (max 1MB for large files)
  /// Returns map with: data (Uint8List), truncated (bool), totalSize (int)
  static Future<Map<String, dynamic>> readTextPreview(List<int> fileId,
      {int maxBytes = 1024 * 1024}) async {
    final result = await _channel.invokeMethod<Map>('readTextPreview', {
      'fileId': fileId,
      'maxBytes': maxBytes,
    });
    return Map<String, dynamic>.from(result!);
  }

  /// Render one PDF page in native memory without writing plaintext PDF to disk.
  static Future<Map<String, dynamic>> renderPdfPage(List<int> fileId,
      {int pageIndex = 0, int width = 1080}) async {
    final result = await _channel.invokeMethod<Map>('renderPdfPage', {
      'fileId': fileId,
      'pageIndex': pageIndex,
      'width': width,
    });
    return Map<String, dynamic>.from(result!);
  }

  /// The native engine commits the selected IDs together. False means the
  /// commit succeeded but the previous root still needs retirement.
  static Future<bool> deleteSelection(String? vaultId, List<List<int>> ids) async {
    final bytes = BytesBuilder(copy: false);
    for (final id in ids) {
      if (id.length != 16) throw ArgumentError('Invalid file ID');
      bytes.add(id);
    }
    return await _channel.invokeMethod<bool>('deleteSelection', {
          'vaultId': vaultId,
          'ids': bytes.takeBytes(),
        }) ??
        false;
  }

  static Future<String> compactVault(String? vaultId, int threshold,
      {required bool manual, required int request}) async {
    return await _channel.invokeMethod<String>('compactVault', {
          'vaultId': vaultId,
          'threshold': threshold,
          'manual': manual,
          'request': request,
        }) ??
        (throw StateError('Cleanup result unavailable'));
  }

  /// Delete an internal metadata entry without scheduling a new cleanup.
  static Future<void> deleteFile(List<int> fileId) async {
    await _channel.invokeMethod('deleteFile', {'fileId': fileId});
  }

  /// Rename a file in the vault
  static Future<void> renameFile(
    List<int> fileId,
    String name, {
    bool allowSystem = false,
  }) async {
    await _channel.invokeMethod('renameFile', {
      'fileId': fileId,
      'name': name,
      'allowSystem': allowSystem,
    });
  }

  /// Copy a file in the vault (re-encrypts to new file ID)
  static Future<List<int>> copyFile(List<int> fileId) async {
    final result =
        await _channel.invokeMethod<List>('copyFile', {'fileId': fileId});
    return (result ?? <int>[]).cast<int>();
  }

  /// Export a decrypted file to external storage via SAF
  /// Returns true if export was successful, false if cancelled
  static Future<bool> exportFile(List<int> fileId, String suggestedName) async {
    return await _channel.invokeMethod<bool>('exportFile', {
          'fileId': fileId,
          'suggestedName': suggestedName,
        }) ??
        false;
  }

  /// Get number of entries in vault
  static Future<int> getEntryCount() async {
    return await _channel.invokeMethod<int>('getEntryCount') ?? 0;
  }

  /// List all files in vault
  static Future<List<Map<String, dynamic>>> listFiles() async {
    final result = await _channel.invokeMethod<List>('listFiles');
    if (result == null) return [];
    return result.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  /// Android returns a single-use approval only after biometrics and consent.
  static Future<bool> authenticateVaultUnlock(Uint8List passphrase) async {
    try {
      final reply =
          await _channel.invokeMethod<Object>('authenticateVaultUnlock');
      if (reply is! String || reply.isEmpty) return reply == true;
      return await upgradeVaultKdf(reply, passphrase);
    } finally {
      passphrase.fillRange(0, passphrase.length, 0);
    }
  }

  static Future<String?> chooseVaultKdf() =>
      _channel.invokeMethod<String>('chooseVaultKdf');

  static Future<bool> upgradeVaultKdf(String reply, Uint8List passphrase) async {
    try {
      return await _channel.invokeMethod<bool>('upgradeVaultKdf', {
            'id': reply,
            'password': passphrase,
          }) ??
          false;
    } finally {
      passphrase.fillRange(0, passphrase.length, 0);
    }
  }

  /// Authenticate with biometric
  static Future<bool> authenticateBiometric({bool throwOnError = false}) async {
    try {
      return await _channel.invokeMethod<bool>('authenticateBiometric') ??
          false;
    } on PlatformException {
      if (throwOnError) {
        rethrow;
      }
      return false;
    }
  }

  // Video methods

  /// Open a video for playback
  /// Returns map with: handle, textureId, width, height, durationMs
  static Future<Map<String, dynamic>> openVideo({
    required List<int> fileId,
    required int chunkCount,
    int durationMs = 0,
    int width = 0,
    int height = 0,
    int size = 0,
  }) async {
    final result = await _channel.invokeMethod<Map>('openVideo', {
      'fileId': fileId,
      'chunkCount': chunkCount,
      'durationMs': durationMs,
      'width': width,
      'height': height,
      'size': size,
    });
    return Map<String, dynamic>.from(result!);
  }

  /// Open an audio file for playback
  /// Returns map with: handle, durationMs
  static Future<Map<String, dynamic>> openAudio({
    required List<int> fileId,
    String? mimeType,
  }) async {
    final result = await _channel.invokeMethod<Map>('openAudio', {
      'fileId': fileId,
      'mimeType': mimeType,
    });
    return Map<String, dynamic>.from(result!);
  }

  /// Play video by handle
  static Future<bool> playVideo(int handle) async {
    return await _channel.invokeMethod<bool>('playVideo', {'handle': handle}) ??
        false;
  }

  /// Pause video by handle
  static Future<bool> pauseVideo(int handle) async {
    return await _channel
            .invokeMethod<bool>('pauseVideo', {'handle': handle}) ??
        false;
  }

  /// Seek video to position (milliseconds)
  static Future<bool> seekVideo(int handle, int positionMs) async {
    return await _channel.invokeMethod<bool>('seekVideo', {
          'handle': handle,
          'positionMs': positionMs,
        }) ??
        false;
  }

  /// Get current video position (milliseconds)
  static Future<int> getVideoPosition(int handle) async {
    return await _channel
            .invokeMethod<int>('getVideoPosition', {'handle': handle}) ??
        0;
  }

  /// Get video duration (milliseconds)
  static Future<int> getVideoDuration(int handle) async {
    return await _channel
            .invokeMethod<int>('getVideoDuration', {'handle': handle}) ??
        0;
  }

  /// Check if video is playing
  static Future<bool> isVideoPlaying(int handle) async {
    return await _channel
            .invokeMethod<bool>('isVideoPlaying', {'handle': handle}) ??
        false;
  }

  /// Close video by handle
  static Future<bool> closeVideo(int handle) async {
    return await _channel
            .invokeMethod<bool>('closeVideo', {'handle': handle}) ??
        false;
  }

  /// Play audio by handle
  static Future<bool> playAudio(int handle) async {
    return await _channel.invokeMethod<bool>('playAudio', {'handle': handle}) ??
        false;
  }

  /// Pause audio by handle
  static Future<bool> pauseAudio(int handle) async {
    return await _channel
            .invokeMethod<bool>('pauseAudio', {'handle': handle}) ??
        false;
  }

  /// Seek audio to position (milliseconds)
  static Future<bool> seekAudio(int handle, int positionMs) async {
    return await _channel.invokeMethod<bool>('seekAudio', {
          'handle': handle,
          'positionMs': positionMs,
        }) ??
        false;
  }

  /// Get current audio position (milliseconds)
  static Future<int> getAudioPosition(int handle) async {
    return await _channel
            .invokeMethod<int>('getAudioPosition', {'handle': handle}) ??
        0;
  }

  /// Get audio duration (milliseconds)
  static Future<int> getAudioDuration(int handle) async {
    return await _channel
            .invokeMethod<int>('getAudioDuration', {'handle': handle}) ??
        0;
  }

  /// Check if audio is playing
  static Future<bool> isAudioPlaying(int handle) async {
    return await _channel
            .invokeMethod<bool>('isAudioPlaying', {'handle': handle}) ??
        false;
  }

  /// Close audio by handle
  static Future<bool> closeAudio(int handle) async {
    return await _channel
            .invokeMethod<bool>('closeAudio', {'handle': handle}) ??
        false;
  }

  /// Export an encrypted vault into a verified local folder.
  static Future<bool> exportVault() async {
    return await _channel.invokeMethod<bool>('exportVault') ?? false;
  }

  /// Import encrypted vault container via SAF (ACTION_OPEN_DOCUMENT)
  static Future<bool> importVault() async {
    return await _channel.invokeMethod<bool>('importVault') ?? false;
  }

  /// Verify password matches the current vault
  static Future<bool> verifyPassword(Uint8List password) async {
    try {
      return await _channel
              .invokeMethod<bool>('verifyPassword', {'password': password}) ??
          false;
    } on PlatformException catch (error) {
      if (error.code == 'AUTH_FAILED') return false;
      rethrow;
    }
  }

  /// Change vault password (requires current password verification)
  static Future<bool> changePassword(
      Uint8List currentPassword, Uint8List newPassword) async {
    try {
      return await _channel.invokeMethod<bool>('changePassword', {
            'currentPassword': currentPassword,
            'newPassword': newPassword,
          }) ??
          false;
    } on PlatformException catch (error) {
      if (error.code == 'AUTH_FAILED') return false;
      rethrow;
    }
  }

  // ========== Multi-Vault Methods ==========

  /// List all vaults on device
  static Future<List<Map<String, dynamic>>> listVaults() async {
    try {
      final result = await _channel.invokeMethod<List>('listVaults');
      if (result == null) return [];
      return result.map((e) => Map<String, dynamic>.from(e as Map)).toList();
    } on PlatformException {
      return [];
    }
  }

  /// Create a new vault with encrypted title
  /// Throws PlatformException on failure with error details
  static Future<Map<String, dynamic>?> createVaultWithTitle({
    required String title,
    required Uint8List password,
  }) async {
    final result = await _channel.invokeMethod<Map>('createVaultWithTitle', {
      'title': title,
      'password': password,
    });
    return result != null ? Map<String, dynamic>.from(result) : null;
  }

  /// Import vault with title (legacy)
  static Future<Map<String, dynamic>?> importVaultWithTitle(
      {required String title}) async {
    try {
      final result = await _channel.invokeMethod<Map>('importVaultWithTitle', {
        'title': title,
      });
      return result != null ? Map<String, dynamic>.from(result) : null;
    } on PlatformException {
      return null;
    }
  }

  /// Import vault file (title is read from inside the vault)
  static Future<Map<String, dynamic>?> importVaultFile() async {
    try {
      final result = await _channel.invokeMethod<Map>('importVaultFile');
      return result != null ? Map<String, dynamic>.from(result) : null;
    } on PlatformException {
      return null;
    }
  }

  /// Pick vault file only (returns URI string, doesn't import)
  /// Use this for 2-step import to show progress indicator in Flutter UI
  static Future<String?> pickVaultFile() {
    return _channel.invokeMethod<String>('pickVaultFile');
  }

  /// Import vault from URI (with progress via TransferProgressService)
  /// Use after pickVaultFile() to import with progress indicator
  static Future<Map<String, dynamic>?> importVaultFromUri(String uri) async {
    final result =
        await _channel.invokeMethod<Map>('importVaultFromUri', {'uri': uri});
    return result != null ? Map<String, dynamic>.from(result) : null;
  }

  /// Get decrypted vault title (requires password)
  static Future<String?> getVaultTitle({
    required String vaultId,
    required Uint8List password,
  }) async {
    return await _channel.invokeMethod<String>('getVaultTitle', {
      'vaultId': vaultId,
      'password': password,
    });
  }

  /// Set vault title (requires password, encrypts new title)
  static Future<bool> setVaultTitle({
    required String vaultId,
    required Uint8List password,
    required String newTitle,
  }) async {
    return await _channel.invokeMethod<bool>('setVaultTitle', {
          'vaultId': vaultId,
          'password': password,
          'newTitle': newTitle,
        }) ??
        false;
  }

  /// Delete a vault completely (password-verified)
  static Future<bool> deleteVault({
    required String vaultId,
    required Uint8List password,
  }) async {
    return await _channel.invokeMethod<bool>('deleteVaultById', {
          'vaultId': vaultId,
          'password': password,
        }) ??
        false;
  }

  /// Query which device-owner verification tier native force-delete will enforce:
  /// 'biometric', 'device_credential', or 'none'.
  static Future<String> getForceDeleteAuthMode() async {
    return await _channel.invokeMethod<String>('getForceDeleteAuthMode') ??
        'biometric';
  }

  /// Force-delete an unrecoverable vault after native tiered owner verification.
  static Future<bool> forceDeleteVault({required String vaultId}) async {
    return await _channel.invokeMethod<bool>('forceDeleteVaultById', {
          'vaultId': vaultId,
        }) ??
        false;
  }

  /// Open a specific vault by ID
  static Future<void> openVaultById({
    required String vaultId,
    required Uint8List password,
  }) async {
    await _channel.invokeMethod('openVaultById', {
      'vaultId': vaultId,
      'password': password,
    });
  }

  /// Export a specific vault
  static Future<bool> exportVaultById({required String vaultId}) async {
    return await _channel.invokeMethod<bool>('exportVaultById', {
          'vaultId': vaultId,
        }) ??
        false;
  }
}
