import 'dart:async';

import 'package:flutter/material.dart';

import '../services/vault_channel.dart';
import '../theme/cyberpunk_theme.dart';
import '../utils/secure_passphrase.dart';

enum _Rating { empty, format, checking, weak, accepted, stronger, unavailable }

/// Shared by both create screens and the change-password dialog. The timer
/// keeps no password copy. A newer edit always invalidates an earlier result.
class NewPassphraseCheck {
  NewPassphraseCheck(this.controller, this.refresh);

  final TextEditingController controller;
  final VoidCallback refresh;
  _Rating _rating = _Rating.empty;
  Timer? _timer;
  int _revision = 0;

  bool get accepted =>
      _rating == _Rating.accepted || _rating == _Rating.stronger;

  void changed(String _) {
    _timer?.cancel();
    final revision = ++_revision;
    if (SecurePassphrase.controllerIsEmpty(controller)) {
      _rating = _Rating.empty;
    } else if (!SecurePassphrase.validNewController(controller)) {
      _rating = _Rating.format;
    } else {
      _rating = _Rating.checking;
      _timer = Timer(const Duration(milliseconds: 300), () => _check(revision));
    }
    refresh();
  }

  Future<void> _check(int revision) async {
    if (revision != _revision) return;
    final bytes = SecurePassphrase.fromController(controller);
    var next = _Rating.unavailable;
    try {
      final rating = await VaultChannel.newPassphraseRating(bytes);
      next = switch (rating) {
        0 => _Rating.format,
        1 => _Rating.weak,
        2 => _Rating.accepted,
        3 => _Rating.stronger,
        _ => _Rating.unavailable,
      };
    } catch (_) {
      // Never approve a password on a missing or failed native check.
    } finally {
      SecurePassphrase.zeroize(bytes);
    }
    if (revision != _revision) return;
    _rating = next;
    refresh();
  }

  void dispose() {
    _revision++;
    _timer?.cancel();
  }
}

class PasswordStrengthMeter extends StatelessWidget {
  const PasswordStrengthMeter({super.key, required this.check});

  final NewPassphraseCheck check;

  @override
  Widget build(BuildContext context) {
    final rating = check._rating;
    if (rating == _Rating.empty) return const SizedBox.shrink();
    final (label, value, color) = switch (rating) {
      _Rating.format => (
          'Use 12+ characters with a digit and a symbol like ! or #.',
          0.2,
          CyberpunkTheme.warning,
        ),
      _Rating.checking => (
          'Checking offline…',
          0.4,
          CyberpunkTheme.textSecondary
        ),
      _Rating.weak => (
          'Too predictable. Try several unrelated words.',
          0.25,
          CyberpunkTheme.error,
        ),
      _Rating.accepted => (
          'Passes offline check',
          0.7,
          CyberpunkTheme.neonGreen
        ),
      _Rating.stronger => ('Strong estimate', 1.0, CyberpunkTheme.neonGreen),
      _ => (
          'Could not check password. Edit it to retry.',
          0.0,
          CyberpunkTheme.error,
        ),
    };
    return Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          LinearProgressIndicator(
            value: value,
            minHeight: 5,
            color: color,
            backgroundColor: CyberpunkTheme.surfaceLight,
            borderRadius: BorderRadius.circular(3),
          ),
          const SizedBox(height: 6),
          Text(label, style: TextStyle(color: color, fontSize: 12)),
        ],
      ),
    );
  }
}
