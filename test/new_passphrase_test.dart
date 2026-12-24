import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:noleak/widgets/password_strength_meter.dart';
import 'package:noleak/widgets/secure_keyboard.dart';
import 'package:noleak/utils/secure_passphrase.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.noleak.vault');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  testWidgets(
      'secure keyboard checks the byte buffer and keeps the field obscured',
      (tester) async {
    final controller = TextEditingController(text: 'oR4!dGzBqW9');
    final check = NewPassphraseCheck(controller, () {});
    addTearDown(() {
      check.dispose();
      SecurePassphrase.disposeController(controller);
    });
    late BuildContext context;
    await tester.pumpWidget(MaterialApp(
      home: SecureKeyboardHost(
        child: Builder(builder: (value) {
          context = value;
          return const SizedBox();
        }),
      ),
    ));
    Uint8List? submitted;
    messenger.setMockMethodCallHandler(channel, (call) async {
      submitted = (call.arguments as Map)['password'] as Uint8List;
      return 2;
    });
    SecureKeyboard.show(context,
        controller: controller, secureInput: true, onChanged: check.changed);
    await tester.pumpAndSettle();
    await tester.tap(find.text('x'));
    await tester.pump(const Duration(milliseconds: 310));
    expect(check.accepted, isTrue);
    expect(submitted, utf8.encode('oR4!dGzBqW9x'));
    expect(controller.text, isNot(contains('oR4')));
    SecurePassphrase.zeroize(submitted);
    await tester.tap(find.byIcon(Icons.backspace));
    await tester.pump();
    expect(check.accepted, isFalse);
    SecurePassphrase.clearController(controller);
    SecureKeyboard.hide();
    await tester.pumpAndSettle();
  });

  testWidgets('old ratings cannot enable an edited password', (tester) async {
    final delayed = Completer<int>();
    var calls = 0;
    MethodCall? received;
    messenger.setMockMethodCallHandler(channel, (call) async {
      received = call;
      calls++;
      if (calls == 1) return delayed.future;
      return calls == 2 ? 1 : 2;
    });
    final controller = TextEditingController();
    final check = NewPassphraseCheck(controller, () {});
    addTearDown(controller.dispose);
    addTearDown(check.dispose);
    controller.text = 'oR4!dGzBqW9x';
    check.changed('');
    await tester.pump(const Duration(milliseconds: 310));
    expect(calls, 1);
    expect(received!.method, 'newPassphraseRating');
    expect((received!.arguments as Map)['password'], isA<Uint8List>());
    controller.text = 'NoLeak123456!';
    check.changed('');
    delayed.complete(3);
    await tester.pump();
    expect(check.accepted, isFalse);
    await tester.pump(const Duration(milliseconds: 310));
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(body: PasswordStrengthMeter(check: check)),
    ));
    expect(find.textContaining('Too predictable'), findsOneWidget);
    expect(check.accepted, isFalse);
    controller.text = 'oR4!dGzBqW9x';
    check.changed('');
    await tester.pump(const Duration(milliseconds: 310));
    expect(check.accepted, isTrue);
    controller.clear();
    check.changed('');
    expect(check.accepted, isFalse);
    expect(calls, 3);
  });

  testWidgets('missing native check fails closed and short input stays local',
      (tester) async {
    var calls = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls++;
      throw PlatformException(code: 'unavailable');
    });
    final controller = TextEditingController(text: 'short');
    final check = NewPassphraseCheck(controller, () {});
    addTearDown(controller.dispose);
    addTearDown(check.dispose);
    check.changed('');
    await tester.pump(const Duration(milliseconds: 310));
    expect(calls, 0);
    controller.text = 'oR4!dGzBqW9x';
    check.changed('');
    await tester.pump(const Duration(milliseconds: 310));
    expect(calls, 1);
    expect(check.accepted, isFalse);
  });
}
