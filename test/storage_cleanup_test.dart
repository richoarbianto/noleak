import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:noleak/screens/vault_home_screen.dart';
import 'package:noleak/services/app_settings.dart';
import 'package:noleak/services/transfer_progress_service.dart';
import 'package:noleak/services/vault_state_manager.dart';
import 'package:noleak/theme/cyberpunk_theme.dart';
import 'package:noleak/widgets/vault_storage.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.noleak.vault');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  test(
      'cleanup percentage requires completion and ignores estimated percentages',
      () {
    TransferProgress event(int done, {bool complete = false}) =>
        TransferProgress.fromMap({
          'bytesProcessed': done,
          'totalBytes': 10000,
          'percent': 100,
          'isComplete': complete
        });
    expect(event(4567).cleanupFraction, 0.4567);
    expect(event(10000).cleanupFraction, lessThan(1));
    expect(event(10000, complete: true).cleanupFraction, 1);
  });

  test('threshold defaults to 25 and only supported values persist', () async {
    SharedPreferences.setMockInitialValues({'cleanup_percent': -1});
    final settings = AppSettings.instance;
    await settings.init();
    expect(settings.cleanupPercent, 25);
    await settings.setCleanupPercent(15);
    await settings.setCleanupPercent(0);
    expect(settings.cleanupPercent, 15);
    expect(
        (await SharedPreferences.getInstance()).getInt('cleanup_percent'), 15);
    await settings.setCleanupPercent(25);
  });

  testWidgets(
      'storage panels fit compact screens and never round 99.99% to complete',
      (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(320, 480);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    for (final panel in [
      VaultStorageDialog(threshold: 25, name: 'folder' * 40, folderCount: 100),
      const VaultStorageDialog(threshold: 25, name: 'Empty', folderCount: 0),
      const VaultStorageDialog(threshold: 25),
      SingleChildScrollView(
          child: VaultCleanupProgress(
        fraction: .9999,
        onLock: () {},
        onActivity: () {},
      )),
    ]) {
      await tester.pumpWidget(MaterialApp(
          theme: CyberpunkTheme.themeData,
          home: Scaffold(
              body: MediaQuery(
            data: const MediaQueryData(textScaler: TextScaler.linear(1.35)),
            child: panel,
          ))));
      expect(tester.takeException(), isNull);
    }
    expect(find.text('99%'), findsOneWidget);
    expect(find.text('100%'), findsNothing);
  });

  testWidgets(
      'one folder deletion commits 100 IDs before one cleanup and keeps deletion after ENOSPC',
      (tester) async {
    final vault = VaultStateManager();
    final calls = <MethodCall>[];
    List<int> id(int n) => List<int>.filled(16, n);
    Map<String, dynamic> entry(int n, String name) =>
        {'fileId': id(n), 'name': name, 'type': 1, 'size': 12, 'createdAt': 0};
    final items = [
      for (var i = 1; i <= 100; i++) entry(i, 'note-$i'),
      entry(101, 'other.txt'),
      entry(102, '__folder_map__')
    ];
    final folderMap = {
      'version': 1,
      'folders': ['Private', 'Private/Inner'],
      'files': {
        for (var i = 1; i <= 100; i++)
          i.toRadixString(16).padLeft(2, '0') * 16:
              i.isEven ? 'Private' : 'Private/Inner'
      }
    };
    final manual = Completer<String>();
    for (final name in ['import_progress', 'transfer_progress']) {
      final progressChannel = MethodChannel('com.noleak.vault/$name');
      messenger.setMockMethodCallHandler(progressChannel, (_) async => null);
      addTearDown(
          () => messenger.setMockMethodCallHandler(progressChannel, null));
    }
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      switch (call.method) {
        case 'listFiles':
          return items;
        case 'readFile':
          return Uint8List.fromList(utf8.encode(jsonEncode(folderMap)));
        case 'deleteSelection':
          expect(call.arguments['ids'],
              Uint8List.fromList([for (var i = 1; i <= 100; i++) ...id(i)]));
          items.removeRange(0, 100);
          return true;
        case 'importBytes':
          items.add(entry(103, '__folder_map__'));
          return id(103);
        case 'deleteFile':
          expect(call.arguments['fileId'], id(102));
          return null;
        case 'compactVault':
          expect(call.arguments['vaultId'], 'fixture');
          expect(call.arguments['threshold'], 25);
          if (call.arguments['manual'] == true) return manual.future;
          if (items.length > 100) return 'idle';
          throw PlatformException(
              code: 'NO_SPACE', message: 'Not enough free space.');
        default:
          throw StateError('Unexpected call ${call.method}');
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await vault.unlockVaultById('fixture');
    await tester.pumpWidget(MaterialApp(
        theme: CyberpunkTheme.themeData,
        home: VaultHomeScreen(stateManager: vault)));
    await tester.pumpAndSettle();
    expect(calls.last.method, 'compactVault');
    calls.clear();
    await tester.longPress(find.text('Private'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete Folder'));
    await tester.pumpAndSettle();
    expect(find.textContaining('100 files'), findsOneWidget);
    await tester.tap(find.text('Delete folder'));
    await tester.pumpAndSettle();
    expect(vault.entries.single.name, 'other.txt');
    expect(vault.folders, isEmpty);
    expect(calls.map((c) => c.method), [
      'deleteSelection',
      'listFiles',
      'importBytes',
      'listFiles',
      'deleteFile',
      'compactVault'
    ]);
    expect(find.textContaining('Cleanup incomplete'), findsOneWidget);
    expect(find.textContaining('Not enough free space'), findsOneWidget);
    await tester.tap(find.descendant(
        of: find.byType(AppBar), matching: find.byIcon(Icons.more_vert)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clean Now'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clean now'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));
    expect(calls.last.arguments['manual'], true);
    expect(find.text('0%'), findsOneWidget);
    await messenger.handlePlatformMessage(
      'com.noleak.vault/transfer_progress',
      const StandardMethodCodec().encodeSuccessEnvelope({
        'operation': 'compact_${calls.last.arguments['request']}',
        'bytesProcessed': 550,
        'totalBytes': 1000,
        'isComplete': false
      }),
      (_) {},
    );
    await tester.pump();
    await tester.pump();
    expect(find.text('55%'), findsOneWidget);
    manual.complete('cleaned');
    await tester.pump();
    await tester.pump();
    expect(find.text('100%'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 250));
    await tester.pumpWidget(const SizedBox.shrink());
    vault.dispose();
  });

  testWidgets(
      'background lock still interrupts active cleanup while idle timer is paused',
      (tester) async {
    SharedPreferences.setMockInitialValues({'idle_timeout_seconds': 10});
    await AppSettings.instance.init();
    final vault = VaultStateManager();
    var closed = false;
    final manual = Completer<String>();
    for (final name in ['import_progress', 'transfer_progress']) {
      final progressChannel = MethodChannel('com.noleak.vault/$name');
      messenger.setMockMethodCallHandler(progressChannel, (_) async => null);
      addTearDown(
          () => messenger.setMockMethodCallHandler(progressChannel, null));
    }
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'listFiles':
          return <Map<String, dynamic>>[];
        case 'compactVault':
          if (call.arguments['manual'] == true) return manual.future;
          return 'idle';
        case 'closeVault':
          closed = true;
          if (!manual.isCompleted) {
            manual.completeError(
                PlatformException(code: 'VAULT_LOCKED', message: 'Locked'));
          }
          return true;
        default:
          throw StateError('Unexpected call ${call.method}');
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await vault.unlockVaultById('fixture');
    await tester.pumpWidget(MaterialApp(
        theme: CyberpunkTheme.themeData,
        home: VaultHomeScreen(stateManager: vault)));
    await tester.pumpAndSettle();
    await tester.tap(find.descendant(
        of: find.byType(AppBar), matching: find.byIcon(Icons.more_vert)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clean Now'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clean now'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 15));
    expect(vault.isLocked, isFalse);
    expect(closed, isFalse);
    vault.onAppLifecycleChange(true);
    await tester.pumpAndSettle();
    expect(vault.isLocked, isTrue);
    expect(closed, isTrue);
    expect(find.text('100%'), findsNothing);
    expect(find.textContaining('retry any unfinished cleanup'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
    vault.dispose();
  });
}
