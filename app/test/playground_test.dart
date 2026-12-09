import 'package:finshield/core/api_client.dart';
import 'package:finshield/core/app_config.dart';
import 'package:finshield/features/playground/playground_screen.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import 'api_client_test.dart' show MemoryStore;

Future<void> _pump(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1080, 2400);
  tester.view.devicePixelRatio = 2.5;
  addTearDown(tester.view.reset);
  final store = MemoryStore();
  final api = ApiClient(
    config: AppConfig(store),
    store: store,
    httpClient: MockClient((_) async => http.Response('{"error":"Not found"}', 404)),
  );
  await tester.pumpWidget(
    Provider.value(
      value: api,
      child: const MaterialApp(home: PlaygroundScreen()),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('AES lab: GCM refuses a tampered ciphertext', (tester) async {
    await _pump(tester);
    expect(find.text('AES-256 lab'), findsOneWidget);

    await tester.tap(find.text('Encrypt').first);
    await tester.pumpAndSettle();
    await tester.dragUntilVisible(
      find.text('Tamper: flip one bit before decrypting'),
      find.byType(ListView).first,
      const Offset(0, -300),
    );
    await tester.ensureVisible(find.text('Tamper: flip one bit before decrypting'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Tamper: flip one bit before decrypting'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Decrypt').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Decrypt').first);
    await tester.pumpAndSettle();
    await tester.dragUntilVisible(
      find.text('GCM refused to decrypt'),
      find.byType(ListView).first,
      const Offset(0, -300),
    );
    await tester.ensureVisible(find.text('GCM refused to decrypt'));
    await tester.pumpAndSettle();
    expect(find.text('GCM refused to decrypt'), findsOneWidget);
  });

  testWidgets('AES lab: CBC silently returns changed data', (tester) async {
    await _pump(tester);
    await tester.tap(find.text('CBC'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Encrypt').first);
    await tester.pumpAndSettle();
    await tester.dragUntilVisible(
      find.text('Tamper: flip one bit before decrypting'),
      find.byType(ListView).first,
      const Offset(0, -300),
    );
    await tester.ensureVisible(find.text('Tamper: flip one bit before decrypting'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Tamper: flip one bit before decrypting'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Decrypt').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Decrypt').first);
    await tester.pumpAndSettle();
    await tester.dragUntilVisible(
      find.text('CBC returned changed data without noticing'),
      find.byType(ListView).first,
      const Offset(0, -300),
    );
    await tester.ensureVisible(find.text('CBC returned changed data without noticing'));
    await tester.pumpAndSettle();
    expect(find.text('CBC returned changed data without noticing'), findsOneWidget);
  });

  testWidgets('Attack lab: IV reuse leaks the secret message', (tester) async {
    await _pump(tester);
    await tester.tap(find.text('Attacks'));
    await tester.pumpAndSettle();
    expect(find.text('1. IV reuse in AES-GCM'), findsOneWidget);
    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Run attack').first);
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });
    await tester.pumpAndSettle();
    expect(find.textContaining('Card PIN 7391'), findsOneWidget);
    expect(find.text('FinShield: new random IV'), findsOneWidget);
  });
}
