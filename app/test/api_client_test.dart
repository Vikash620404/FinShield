import 'dart:convert';

import 'package:finshield/core/api_client.dart';
import 'package:finshield/core/app_config.dart';
import 'package:finshield/core/secure_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

class MemoryStore implements KeyValueStore {
  final values = <String, String>{};

  @override
  Future<String?> read(String key) async => values[key];

  @override
  Future<void> write(String key, String value) async => values[key] = value;

  @override
  Future<void> delete(String key) async => values.remove(key);
}

/// A tiny fake of the FinShield auth API with single-use refresh tokens.
class FakeServer {
  int generation = 1;
  int refreshCalls = 0;
  final usedRefreshTokens = <String>{};
  final expiredAccess = <String>{};

  String get access => 'access-$generation';
  String get refresh => 'refresh-$generation';

  Future<http.Response> handle(http.Request req) async {
    switch (req.url.path) {
      case '/api/auth/login':
        return _json(200, {'accessToken': access, 'refreshToken': refresh, 'expiresIn': 900, 'tokenType': 'Bearer'});
      case '/api/auth/refresh':
        refreshCalls++;
        final token = (jsonDecode(req.body) as Map)['refreshToken'] as String;
        await Future<void>.delayed(const Duration(milliseconds: 20));
        if (token != refresh || !usedRefreshTokens.add(token)) {
          return _json(401, {'error': 'Invalid refresh token'});
        }
        generation++;
        return _json(200, {'accessToken': access, 'refreshToken': refresh, 'expiresIn': 900, 'tokenType': 'Bearer'});
      case '/api/auth/me':
        final auth = req.headers['Authorization'] ?? '';
        if (auth != 'Bearer $access' || expiredAccess.contains(auth.replaceFirst('Bearer ', ''))) {
          return _json(401, {'error': 'Invalid or missing access token'});
        }
        return _json(200, {'id': 'u1', 'email': 'user@example.com'});
      case '/api/auth/register':
        return _json(409, {'error': 'Email already registered'});
    }
    return _json(404, {'error': 'Not found'});
  }

  static http.Response _json(int status, Object body) =>
      http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});
}

void main() {
  late FakeServer server;
  late MemoryStore store;
  late ApiClient api;

  setUp(() {
    server = FakeServer();
    store = MemoryStore();
    api = ApiClient(config: AppConfig(store), store: store, httpClient: MockClient(server.handle));
  });

  test('login keeps the access token in memory and the refresh token in secure storage', () async {
    await api.login('user@example.com', 'CorrectHorse42battery', 'Test');
    expect(api.hasSession, isTrue);
    expect(store.values[ApiClient.refreshTokenKey], 'refresh-1');
    expect(store.values.values, isNot(contains('access-1')));
  });

  test('parallel requests with an expired access token share ONE refresh', () async {
    await api.login('user@example.com', 'CorrectHorse42battery', 'Test');
    server.expiredAccess.add('access-1'); // 15 minutes later: access-1 has expired

    final results = await Future.wait([api.me(), api.me(), api.me()]);
    expect(results.map((r) => r['email']), everyElement('user@example.com'));
    expect(server.refreshCalls, 1);
    expect(store.values[ApiClient.refreshTokenKey], 'refresh-2');
  });

  test('a refused refresh clears the stored token and reports the session as expired', () async {
    store.values[ApiClient.refreshTokenKey] = 'stolen-and-already-used';
    var expired = false;
    api.onSessionExpired = () => expired = true;

    await expectLater(api.me(), throwsA(isA<ApiException>().having((e) => e.status, 'status', 401)));
    expect(expired, isTrue);
    expect(store.values.containsKey(ApiClient.refreshTokenKey), isFalse);
  });

  test('server error messages reach the user', () async {
    await expectLater(
      api.register('user@example.com', 'CorrectHorse42battery'),
      throwsA(isA<ApiException>().having((e) => e.message, 'message', 'Email already registered')),
    );
  });

  test('an unreachable server gives a network error, not a crash', () async {
    final offline = ApiClient(
      config: AppConfig(store),
      store: store,
      httpClient: MockClient((_) async => throw http.ClientException('connection refused')),
    );
    await expectLater(offline.health(), throwsA(isA<ApiException>().having((e) => e.isNetwork, 'isNetwork', true)));
  });
}
