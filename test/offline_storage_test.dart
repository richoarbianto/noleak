import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:noleak/services/vault_channel.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.noleak.vault');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('storage policy refusals reach the import and export UI', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      throw PlatformException(code: 'LOCAL_STORAGE_ONLY');
    });
    final blocked = throwsA(isA<PlatformException>().having(
      (error) => error.code,
      'code',
      'LOCAL_STORAGE_ONLY',
    ));
    await expectLater(VaultChannel.pickFile(), blocked);
    await expectLater(VaultChannel.pickFolder(), blocked);
    await expectLater(VaultChannel.pickVaultFile(), blocked);
    await expectLater(
        VaultChannel.importVaultFromUri('content://cloud'), blocked);
    await expectLater(VaultChannel.exportVault(), blocked);
    await expectLater(VaultChannel.exportVaultById(vaultId: 'test'), blocked);
    await expectLater(VaultChannel.exportFile([1], 'test.txt'), blocked);
  });

  test('cancelling the picker is still distinct from a refusal', () async {
    messenger.setMockMethodCallHandler(channel, (call) async => null);
    expect(await VaultChannel.pickFile(), isNull);
    expect(await VaultChannel.pickFolder(), isNull);
    expect(await VaultChannel.pickVaultFile(), isNull);
    expect(await VaultChannel.exportVaultById(vaultId: 'test'), isFalse);
    expect(await VaultChannel.exportFile([1], 'test.txt'), isFalse);
  });
}
