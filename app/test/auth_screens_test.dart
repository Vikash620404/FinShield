import 'dart:convert';

import 'package:finshield/core/api_client.dart';
import 'package:finshield/core/app_config.dart';
import 'package:finshield/core/session.dart';
import 'package:finshield/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import 'api_client_test.dart' show MemoryStore;

/// Fake backend: one registered user, correct password "CorrectHorse42battery".
Future<http.Response> _backend(http.Request req) async {
  http.Response json(int s, Object b) => http.Response(jsonEncode(b), s, headers: {'content-type': 'application/json'});
  switch (req.url.path) {
    case '/api/auth/login':
      final body = jsonDecode(req.body) as Map;
      if (body['password'] != 'CorrectHorse42battery') return json(401, {'error': 'Invalid email or password'});
      return json(200, {'accessToken': 'a1', 'refreshToken': 'r1', 'expiresIn': 900, 'tokenType': 'Bearer'});
    case '/api/auth/register':
      return json(201, {'id': 'u1', 'email': 'new@example.com'});
    case '/api/auth/me':
      return json(200, {'id': 'u1', 'email': 'new@example.com', 'createdAt': 1795400000000});
    case '/api/cards':
      return json(200, [
        {
          'id': 'tok_AAAAAAAAAAAAAAAAAAAAAA',
          'brand': 'visa',
          'bin': '424242',
          'last4': '4242',
          'masked': '4242 42•• •••• 4242',
          'holder': 'ADA LOVELACE',
          'expMonth': 12,
          'expYear': 2030,
          'expired': false,
          'createdAt': 1795400000000,
        },
      ]);
    case '/api/auth/sessions':
      return json(200, [
        {
          'id': 'f1',
          'device': 'Test device',
          'startedAt': 1795400000000,
          'lastRefreshAt': 1795400000000,
          'expiresAt': 1796000000000,
        },
      ]);
  }
  return json(404, {'error': 'Not found'});
}

Future<Session> _pumpApp(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1080, 2400);
  tester.view.devicePixelRatio = 2.5;
  addTearDown(tester.view.reset);

  final store = MemoryStore();
  final config = AppConfig(store);
  final api = ApiClient(config: config, store: store, httpClient: MockClient(_backend));
  final session = Session(api: api, store: store);
  await tester.pumpWidget(
    MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: config),
        Provider.value(value: api),
        ChangeNotifierProvider.value(value: session),
      ],
      child: const FinShieldApp(),
    ),
  );
  await tester.runAsync(session.start);
  await tester.pumpAndSettle();
  return session;
}

void main() {
  testWidgets('login validates input and shows the server error', (tester) async {
    await _pumpApp(tester);
    expect(find.text('Welcome back'), findsOneWidget);

    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await tester.pumpAndSettle();
    expect(find.text('Enter your email'), findsOneWidget);
    expect(find.text('Enter your password'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextFormField, 'Email'), 'new@example.com');
    await tester.enterText(find.widgetWithText(TextFormField, 'Password'), 'WrongPassword99');
    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
      await Future<void>.delayed(const Duration(milliseconds: 50));
    });
    await tester.pumpAndSettle();
    expect(find.text('Invalid email or password'), findsOneWidget);
  });

  testWidgets('sign up shows the password rules, then lands on the home screen', (tester) async {
    final session = await _pumpApp(tester);
    await tester.tap(find.text('Create one'));
    await tester.pumpAndSettle();
    expect(find.text('Create your account'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextFormField, 'Email'), 'new@example.com');
    await tester.enterText(find.widgetWithText(TextFormField, 'Password'), 'short');
    await tester.pump();
    expect(find.byIcon(Icons.radio_button_unchecked), findsWidgets);

    await tester.enterText(find.widgetWithText(TextFormField, 'Password'), 'CorrectHorse42battery');
    await tester.enterText(find.widgetWithText(TextFormField, 'Confirm password'), 'CorrectHorse42battery');
    await tester.pump();
    expect(find.byIcon(Icons.check_circle), findsNWidgets(4));

    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Create account'));
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });
    await tester.pumpAndSettle();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
    await tester.pumpAndSettle();

    expect(session.status, AuthStatus.signedIn);
    expect(find.text('new'), findsOneWidget); // greeting uses the part before @
    expect(find.text('Card Vault'), findsNWidgets(2)); // summary card + module tile
    expect(find.text('1 card · encrypted with AES-256-GCM'), findsOneWidget);
    expect(find.text('Live'), findsNWidgets(6)); // all six modules are built
    // Sessions and protection live on their own bottom-bar tabs, not on the home page.
    expect(find.text('Test device'), findsNothing);
    await tester.tap(find.text('Sessions'));
    await tester.pump();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
    await tester.pumpAndSettle();
    expect(find.text('Test device'), findsOneWidget);
    expect(find.text('Sign out of all devices'), findsOneWidget);

    await tester.tap(find.text('Protection'));
    await tester.pumpAndSettle();
    expect(find.text('How this session is protected'), findsOneWidget);
    expect(find.text('Test device'), findsNothing);

    await tester.tap(find.text('Home'));
    await tester.pumpAndSettle();

    // Open the vault: the card shows masked, never in full.
    await tester.runAsync(() async {
      await tester.tap(find.text('1 card · encrypted with AES-256-GCM'));
      await Future<void>.delayed(const Duration(milliseconds: 50));
    });
    await tester.pumpAndSettle();
    expect(find.text('4242 42•• •••• 4242'), findsOneWidget);
    expect(find.text('ADA LOVELACE'), findsOneWidget);

    session.dispose(); // stop the idle timer
  });
}
