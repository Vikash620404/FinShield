import 'dart:convert';

import 'package:finshield/core/api_client.dart';
import 'package:finshield/core/app_config.dart';
import 'package:finshield/core/biometric.dart';
import 'package:finshield/core/session.dart';
import 'package:finshield/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import 'api_client_test.dart' show MemoryStore;

class FakeBiometric implements BiometricAuth {
  bool isAvailable = true;
  bool succeed = true;
  int prompts = 0;

  @override
  Future<bool> available() async => isAvailable;

  @override
  Future<String> methodLabel() async => 'fingerprint';

  @override
  Future<BiometricResult> authenticate(String reason) async {
    prompts++;
    return succeed ? const BiometricResult.ok() : const BiometricResult.failed('Not recognised. Try again.');
  }
}

class Backend {
  int refreshes = 0;
  int logouts = 0;

  Future<http.Response> handle(http.Request req) async {
    http.Response json(int s, Object b) =>
        http.Response(jsonEncode(b), s, headers: {'content-type': 'application/json'});
    switch (req.url.path) {
      case '/api/auth/refresh':
        refreshes++;
        return json(200, {'accessToken': 'a$refreshes', 'refreshToken': 'r$refreshes', 'expiresIn': 900});
      case '/api/auth/me':
        return json(200, {'id': 'u1', 'email': 'demo@finshield.dev', 'createdAt': 1795400000000});
      case '/api/auth/logout':
        logouts++;
        return http.Response('', 204);
      case '/api/auth/sessions':
        return json(200, []);
      case '/api/cards':
        return json(200, []);
    }
    return json(404, {'error': 'Not found'});
  }
}

({Session session, Backend backend, FakeBiometric bio, MemoryStore store, ApiClient api}) make({
  bool biometricOn = true,
  bool hasRefreshToken = true,
}) {
  final store = MemoryStore();
  if (hasRefreshToken) store.values[ApiClient.refreshTokenKey] = 'r0';
  if (biometricOn) store.values[Session.biometricKey] = 'on';
  final backend = Backend();
  final api = ApiClient(config: AppConfig(store), store: store, httpClient: MockClient(backend.handle));
  final bio = FakeBiometric();
  final session = Session(api: api, store: store, biometric: bio, lockAfter: const Duration(milliseconds: 50));
  return (session: session, backend: backend, bio: bio, store: store, api: api);
}

void main() {
  test('biometric off: the stored session resumes as before', () async {
    final t = make(biometricOn: false);
    await t.session.start();
    expect(t.session.locked, isFalse);
    expect(t.session.status, AuthStatus.signedIn);
    expect(t.bio.prompts, 0);
    t.session.dispose();
  });

  test('biometric on: starts locked and does not touch the refresh token until unlocked', () async {
    final t = make();
    await t.session.start();
    expect(t.session.locked, isTrue);
    expect(t.session.status, AuthStatus.starting);
    expect(t.backend.refreshes, 0);

    expect(await t.session.unlock(), isTrue);
    expect(t.session.locked, isFalse);
    expect(t.session.status, AuthStatus.signedIn);
    expect(t.backend.refreshes, 1);
    t.session.dispose();
  });

  test('a failed unlock keeps the app locked and the session unused', () async {
    final t = make();
    await t.session.start();
    t.bio.succeed = false;
    expect(await t.session.unlock(), isFalse);
    expect(t.session.locked, isTrue);
    expect(t.session.lockError, 'Not recognised. Try again.');
    expect(t.backend.refreshes, 0);
    t.session.dispose();
  });

  test('"use password instead" revokes the stored session and shows sign-in', () async {
    final t = make();
    await t.session.start();
    await t.session.usePassword();
    expect(t.session.locked, isFalse);
    expect(t.session.status, AuthStatus.signedOut);
    expect(t.store.values[ApiClient.refreshTokenKey], isNull);
    expect(t.backend.logouts, 1);
    t.session.dispose();
  });

  test('locks again after time in the background, not after a quick switch', () async {
    final t = make(biometricOn: false);
    await t.session.start();
    expect(await t.session.setBiometricEnabled(true), isNull);

    t.session.appPaused();
    t.session.appResumed(); // immediate return: no lock
    expect(t.session.locked, isFalse);

    t.session.appPaused();
    await Future<void>.delayed(const Duration(milliseconds: 80));
    t.session.appResumed();
    expect(t.session.locked, isTrue);
    expect(await t.session.unlock(), isTrue);
    expect(t.session.locked, isFalse);
    expect(t.backend.refreshes, 1); // the token in memory is still used: no extra refresh
    t.session.dispose();
  });

  test('turning it on needs a screen lock and one successful unlock', () async {
    final t = make(biometricOn: false, hasRefreshToken: false);
    t.bio.isAvailable = false;
    expect(await t.session.setBiometricEnabled(true), contains('no screen lock'));
    t.bio.isAvailable = true;
    t.bio.succeed = false;
    expect(await t.session.setBiometricEnabled(true), isNotNull);
    expect(t.session.biometricEnabled, isFalse);
    t.bio.succeed = true;
    expect(await t.session.setBiometricEnabled(true), isNull);
    expect(t.store.values[Session.biometricKey], 'on');
    expect(await t.session.setBiometricEnabled(false), isNull);
    expect(t.store.values[Session.biometricKey], isNull);
  });

  testWidgets('the lock screen covers the app and unlocks it', (tester) async {
    tester.view.physicalSize = const Size(1080, 2400);
    tester.view.devicePixelRatio = 2.5;
    addTearDown(tester.view.reset);
    final t = make();
    t.bio.succeed = false; // the automatic prompt fails first
    await tester.pumpWidget(
      MultiProvider(
        providers: [
          ChangeNotifierProvider.value(value: t.api.config),
          Provider.value(value: t.api),
          ChangeNotifierProvider.value(value: t.session),
        ],
        child: const FinShieldApp(),
      ),
    );
    await tester.runAsync(t.session.start);
    // The splash spinner under the lock screen never settles: pump frames instead.
    await tester.pump();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('FinShield is locked'), findsOneWidget);
    expect(find.text('Not recognised. Try again.'), findsOneWidget);

    t.bio.succeed = true;
    await tester.runAsync(() async {
      await tester.tap(find.text('Unlock with fingerprint'));
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });
    await tester.pump();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('FinShield is locked'), findsNothing);
    expect(t.session.status, AuthStatus.signedIn);
    t.session.dispose();
  });
}
