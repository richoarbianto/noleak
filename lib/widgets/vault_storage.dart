import 'package:flutter/material.dart';

import '../theme/cyberpunk_theme.dart';

const _brightRed = Color(0xffff7676);
const _panel = Color(0xff141616);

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
