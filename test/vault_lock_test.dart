import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:noleak/services/app_settings.dart';
import 'package:noleak/services/vault_state_manager.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.noleak.vault');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late VaultStateManager vault;
  late List<String> calls;

  setUp(() {
    vault = VaultStateManager();
    calls = [];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      switch (call.method) {
        case 'listFiles':
          return [
            {
              'fileId': [1],
              'name': 'sample.txt',
              'type': 1,
              'size': 10,
              'createdAt': 0,
            },
          ];
        case 'authenticateBiometric':
        case 'isVaultOpen':
          return false;
        case 'closeVault':
          return null;
        default:
          throw StateError('Unexpected call: ${call.method}');
      }
    });
  });

  tearDown(() {
    vault.dispose();
    messenger.setMockMethodCallHandler(channel, null);
  });

  void expectLocked() {
    expect(vault.isLocked, isTrue);
    expect(vault.currentVaultId, isNull);
    expect(vault.entries, isEmpty);
    expect(calls.where((name) => name == 'closeVault'), hasLength(1));
  }

  testWidgets('backgrounding clears visible entries and closes the vault',
      (tester) async {
    await vault.unlockVaultById('test-vault');
    expect(vault.entries.single.name, 'sample.txt');
    vault.onAppLifecycleChange(true);
    await tester.pump();
    expectLocked();
  });

  testWidgets('resuming with a closed native vault returns to locked state',
      (tester) async {
    await vault.unlockVaultById('test-vault');
    vault.onAppLifecycleChange(false);
    await tester.pump();
    expect(calls, contains('isVaultOpen'));
    expectLocked();
  });

  testWidgets('idle lock resumes after a cancelled transfer', (tester) async {
    await vault.unlockVaultById('test-vault');
    final idle = Duration(seconds: AppSettings.instance.idleTimeoutSeconds);
    await vault.runWithFrozenTimers(() async {
      await tester.pump(idle);
      expect(vault.isLocked, isFalse);
      return false;
    });
    await tester.pump(idle);
    expectLocked();
  });

  testWidgets('declining biometric renewal closes an active vault',
      (tester) async {
    await vault.unlockVaultById('test-vault');
    final seconds = AppSettings.instance.sessionLimitMinutes * 60;
    for (var i = 0; i < seconds; i += 5) {
      vault.recordActivity();
      await tester.pump(const Duration(seconds: 5));
    }
    expect(calls, contains('authenticateBiometric'));
    expectLocked();
  });
}
