import 'dart:async';

import 'package:flutter/material.dart';

import '../theme/cyberpunk_theme.dart';

const _brightRed = Color(0xffff7676);
const _amber = Color(0xffffbb63);
const _panel = Color(0xff141616);

String formatVaultBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

String formatVaultDate(DateTime date) =>
    '${date.day}/${date.month}/${date.year}';

enum VaultDeleteAction { password, force }

class VaultStorageDialog extends StatelessWidget {
  const VaultStorageDialog({
    super.key,
    required this.threshold,
    this.name,
    this.folderCount,
  });

  final int threshold;
  final String? name;
  final int? folderCount;

  @override
  Widget build(BuildContext context) {
    final cleaning = name == null;
    final folder = folderCount != null;
    final accent = cleaning ? CyberpunkTheme.neonGreen : _brightRed;
    final noun = folder ? 'folder' : 'file';
    final count = folderCount;
    final scope = count == null
        ? 'This file will be removed from the vault.'
        : count == 0
            ? 'This removes the folder and any empty subfolders.'
            : 'This removes the folder, all subfolders, and $count ${count == 1 ? "file" : "files"}.';
    return Dialog(
      backgroundColor: _panel,
      insetPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 22),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
        side: const BorderSide(color: CyberpunkTheme.surfaceBorder),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 396),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(22),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              _StorageLabel(
                icon: cleaning
                    ? Icons.cleaning_services_outlined
                    : Icons.delete_outline,
                color: accent,
                text: cleaning ? 'VAULT STORAGE' : 'PERMANENT DELETION',
              ),
              const SizedBox(height: 14),
              Text(
                cleaning ? 'Clean vault now?' : 'Delete this $noun?',
                style: const TextStyle(
                    fontSize: 23,
                    height: 1.15,
                    fontWeight: FontWeight.w600,
                    color: Colors.white),
              ),
              const SizedBox(height: 16),
              Container(
                decoration: BoxDecoration(
                  color: CyberpunkTheme.surfaceLight,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: CyberpunkTheme.surfaceBorder),
                ),
                padding: const EdgeInsets.all(14),
                child: Row(children: [
                  Icon(
                      cleaning
                          ? Icons.storage_rounded
                          : folder
                              ? Icons.folder_outlined
                              : Icons.insert_drive_file_outlined,
                      color: accent,
                      size: 21),
                  const SizedBox(width: 12),
                  Expanded(
                      child: Text(
                    cleaning ? 'Bypass the $threshold% threshold' : name!,
                    maxLines: 3,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        color: Colors.white,
                        fontSize: 14,
                        fontWeight: FontWeight.w600),
                  )),
                ]),
              ),
              const SizedBox(height: 16),
              Text(
                cleaning
                    ? 'NoLeak copies and verifies the remaining files before replacing the vault. Allow space for a temporary copy.'
                    : '$scope This cannot be undone.',
                style: const TextStyle(
                    color: Colors.white, fontSize: 14, height: 1.45),
              ),
              const SizedBox(height: 10),
              Text(
                cleaning
                    ? 'Locking interrupts the copy. Existing backups stay unchanged.'
                    : 'Automatic cleanup runs when at least $threshold% of the vault can be reclaimed. Existing backups stay unchanged.',
                style: const TextStyle(
                    color: CyberpunkTheme.textSecondary,
                    height: 1.45,
                    fontSize: 13),
              ),
              const SizedBox(height: 22),
              FilledButton(
                onPressed: () => Navigator.pop(context, true),
                style: FilledButton.styleFrom(
                  backgroundColor: accent,
                  foregroundColor: Colors.black,
                  shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12)),
                  minimumSize: const Size.fromHeight(48),
                ),
                child: Text(cleaning ? 'Clean now' : 'Delete $noun',
                    style: const TextStyle(fontWeight: FontWeight.w700)),
              ),
              const SizedBox(height: 4),
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text('Cancel',
                    style: TextStyle(color: CyberpunkTheme.textSecondary)),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _StorageLabel extends StatelessWidget {
  const _StorageLabel(
      {required this.icon, required this.text, required this.color});
  final IconData icon;
  final String text;
  final Color color;

  @override
  Widget build(BuildContext context) => Row(children: [
        Icon(icon, color: color, size: 22),
        const SizedBox(width: 10),
        Expanded(
            child: Text(text,
                style: TextStyle(
                  color: color,
                  fontSize: 12,
                  letterSpacing: 1.35,
                  fontWeight: FontWeight.bold,
                ))),
      ]);
}

class VaultCleanupProgress extends StatelessWidget {
  const VaultCleanupProgress({
    super.key,
    required this.fraction,
    required this.onLock,
    required this.onActivity,
  });

  final double fraction;
  final VoidCallback onLock;
  final VoidCallback onActivity;

  @override
  Widget build(BuildContext context) {
    final done = fraction == 1;
    final percent = (fraction * 100).floor();
    final title = done
        ? 'Cleanup complete'
        : percent >= 99
            ? 'Finishing cleanup'
            : 'Cleaning vault';
    return Listener(
      onPointerDown: (_) => onActivity(),
      child: Container(
        padding: const EdgeInsets.all(24),
        constraints: const BoxConstraints(maxWidth: 396),
        decoration: BoxDecoration(
          color: _panel,
          borderRadius: BorderRadius.circular(22),
          border: Border.all(color: CyberpunkTheme.surfaceBorder),
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _StorageLabel(
              icon: done ? Icons.check_circle_outline : Icons.shield_outlined,
              color: CyberpunkTheme.neonGreen,
              text: 'VAULT STORAGE',
            ),
            const SizedBox(height: 16),
            Wrap(
                alignment: WrapAlignment.spaceBetween,
                spacing: 12,
                runSpacing: 6,
                children: [
                  Text(title,
                      style: const TextStyle(
                          fontSize: 20, fontWeight: FontWeight.w600)),
                  Text('$percent%',
                      style: const TextStyle(
                          fontSize: 20,
                          color: CyberpunkTheme.neonGreen,
                          fontWeight: FontWeight.bold,
                          fontFeatures: [FontFeature.tabularFigures()])),
                ]),
            const SizedBox(height: 14),
            LinearProgressIndicator(
              value: fraction,
              color: CyberpunkTheme.neonGreen,
              backgroundColor: CyberpunkTheme.surfaceBorder,
              minHeight: 7,
              borderRadius: BorderRadius.circular(6),
              semanticsLabel: title,
            ),
            const SizedBox(height: 14),
            Text(
                done
                    ? 'The verified copy has been saved.'
                    : 'Copying and verifying active data. Keep the vault open. Locking stops the copy.',
                style: const TextStyle(
                    color: CyberpunkTheme.textSecondary,
                    height: 1.45,
                    fontSize: 13)),
            if (!done) ...[
              const SizedBox(height: 12),
              TextButton.icon(
                  onPressed: onLock,
                  icon: const Icon(Icons.lock_outline, size: 17),
                  label: const Text('Lock now')),
            ],
          ],
        ),
      ),
    );
  }
}

class VaultDeleteDialog extends StatelessWidget {
  const VaultDeleteDialog({
    super.key,
    required this.vaultLabel,
    required this.sizeBytes,
    required this.createdAt,
    this.revealedTitle,
  });

  final String vaultLabel;
  final int sizeBytes;
  final DateTime createdAt;
  final String? revealedTitle;

  @override
  Widget build(BuildContext context) {
    final title = (revealedTitle != null && revealedTitle!.isNotEmpty)
        ? '$revealedTitle  ·  $vaultLabel'
        : vaultLabel;
    return Dialog(
      backgroundColor: _panel,
      insetPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 22),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
        side: const BorderSide(color: CyberpunkTheme.surfaceBorder),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 396),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(22),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              const _StorageLabel(
                icon: Icons.delete_outline,
                color: _brightRed,
                text: 'PERMANENT DELETION',
              ),
              const SizedBox(height: 14),
              const Text(
                'Delete this vault?',
                style: TextStyle(
                  fontSize: 23,
                  height: 1.15,
                  fontWeight: FontWeight.w600,
                  color: Colors.white,
                ),
              ),
              const SizedBox(height: 16),
              _VaultSummaryCard(
                icon: Icons.lock_outline,
                accent: _brightRed,
                title: title,
                subtitle:
                    '${formatVaultBytes(sizeBytes)}  ·  Created ${formatVaultDate(createdAt)}',
              ),
              const SizedBox(height: 16),
              const Text(
                'Enter this vault\'s password to permanently delete all encrypted files. This cannot be undone.',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 14,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 10),
              const Text(
                'Existing backups outside this app stay unchanged.',
                style: TextStyle(
                  color: CyberpunkTheme.textSecondary,
                  fontSize: 13,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 22),
              FilledButton(
                onPressed: () =>
                    Navigator.pop(context, VaultDeleteAction.password),
                style: FilledButton.styleFrom(
                  backgroundColor: _brightRed,
                  foregroundColor: Colors.black,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  minimumSize: const Size.fromHeight(48),
                ),
                child: const Text(
                  'Delete with password',
                  style: TextStyle(fontWeight: FontWeight.w700),
                ),
              ),
              const SizedBox(height: 4),
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text(
                  'Cancel',
                  style: TextStyle(color: CyberpunkTheme.textSecondary),
                ),
              ),
              const Divider(
                color: CyberpunkTheme.surfaceBorder,
                height: 20,
              ),
              TextButton(
                onPressed: () =>
                    Navigator.pop(context, VaultDeleteAction.force),
                style: TextButton.styleFrom(
                  foregroundColor: _amber,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 10,
                  ),
                ),
                child: const Text(
                  "Forgot password or can't open? Force delete",
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class ForceDeleteVaultDialog extends StatefulWidget {
  const ForceDeleteVaultDialog({
    super.key,
    required this.vaultLabel,
    required this.sizeBytes,
    required this.createdAt,
    required this.authMode,
    this.revealedTitle,
    this.countdownSeconds = 5,
  });

  final String vaultLabel;
  final int sizeBytes;
  final DateTime createdAt;
  final String authMode;
  final String? revealedTitle;
  final int countdownSeconds;

  @override
  State<ForceDeleteVaultDialog> createState() => _ForceDeleteVaultDialogState();
}

class _ForceDeleteVaultDialogState extends State<ForceDeleteVaultDialog> {
  late int _remaining;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _remaining = widget.countdownSeconds;
    if (_remaining > 0) {
      _timer = Timer.periodic(const Duration(seconds: 1), (timer) {
        if (!mounted) {
          timer.cancel();
          return;
        }
        setState(() {
          _remaining--;
          if (_remaining <= 0) {
            _remaining = 0;
            timer.cancel();
          }
        });
      });
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  String get _verificationNotice => switch (widget.authMode) {
        'biometric' =>
          'Strong biometric verification is required before this vault is deleted.',
        'device_credential' =>
          'Your device PIN, pattern, or password is required before this vault is deleted.',
        _ =>
          'No biometric or screen lock is set on this device. Wait for the countdown to confirm permanent deletion.',
      };

  @override
  Widget build(BuildContext context) {
    final title = (widget.revealedTitle != null &&
            widget.revealedTitle!.isNotEmpty)
        ? '${widget.revealedTitle}  ·  ${widget.vaultLabel}'
        : widget.vaultLabel;
    final ready = _remaining <= 0;
    return Dialog(
      backgroundColor: _panel,
      insetPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 22),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
        side: BorderSide(color: _brightRed.withOpacity(0.45)),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 396),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(22),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              const _StorageLabel(
                icon: Icons.warning_amber_rounded,
                color: _amber,
                text: 'FORCE DELETE VAULT',
              ),
              const SizedBox(height: 14),
              Text(
                'Force delete ${widget.vaultLabel}?',
                style: const TextStyle(
                  fontSize: 23,
                  height: 1.15,
                  fontWeight: FontWeight.w600,
                  color: Colors.white,
                ),
              ),
              const SizedBox(height: 16),
              _VaultSummaryCard(
                icon: Icons.folder_delete_outlined,
                accent: _brightRed,
                title: title,
                subtitle:
                    '${formatVaultBytes(widget.sizeBytes)}  ·  Created ${formatVaultDate(widget.createdAt)}',
                borderColor: _brightRed.withOpacity(0.4),
              ),
              const SizedBox(height: 16),
              const Text(
                'All encrypted files in this vault will be permanently destroyed. Without a separate backup, nothing can be recovered.',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 14,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 10),
              Text(
                _verificationNotice,
                style: const TextStyle(
                  color: _amber,
                  fontSize: 13,
                  height: 1.45,
                  fontWeight: FontWeight.w500,
                ),
              ),
              const SizedBox(height: 22),
              FilledButton(
                onPressed: ready ? () => Navigator.pop(context, true) : null,
                style: FilledButton.styleFrom(
                  backgroundColor: _brightRed,
                  foregroundColor: Colors.black,
                  disabledBackgroundColor: CyberpunkTheme.surfaceLight,
                  disabledForegroundColor: CyberpunkTheme.textHint,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  minimumSize: const Size.fromHeight(48),
                ),
                child: Text(
                  ready ? 'Force delete' : 'Force delete (${_remaining}s)',
                  style: const TextStyle(
                    fontWeight: FontWeight.w700,
                    fontFeatures: [FontFeature.tabularFigures()],
                  ),
                ),
              ),
              const SizedBox(height: 4),
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text(
                  'Cancel',
                  style: TextStyle(color: CyberpunkTheme.textSecondary),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _VaultSummaryCard extends StatelessWidget {
  const _VaultSummaryCard({
    required this.icon,
    required this.accent,
    required this.title,
    required this.subtitle,
    this.borderColor,
  });

  final IconData icon;
  final Color accent;
  final String title;
  final String subtitle;
  final Color? borderColor;

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        color: CyberpunkTheme.surfaceLight,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: borderColor ?? CyberpunkTheme.surfaceBorder,
        ),
      ),
      padding: const EdgeInsets.all(14),
      child: Row(
        children: [
          Icon(icon, color: accent, size: 22),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  subtitle,
                  style: const TextStyle(
                    color: CyberpunkTheme.textSecondary,
                    fontSize: 12,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
