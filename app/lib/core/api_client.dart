import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:pointycastle/export.dart' show InvalidCipherTextException, RSAPublicKey;

import 'app_config.dart';
import 'crypto/hybrid.dart';
import 'p2p/p2p_crypto.dart';
import 'secure_store.dart';
import 'vault_models.dart';

/// An error to show the user. [status] 0 means the server could not be reached.
class ApiException implements Exception {
  ApiException(this.status, this.message);

  final int status;
  final String message;

  bool get isNetwork => status == 0;

  @override
  String toString() => message;
}

/// Talks to the FinShield backend and owns the tokens.
///
/// * Access token (RS256 JWT, 15 min): memory only.
/// * Refresh token (opaque, 7 days, single use): secure storage.
///
/// On a 401 it refreshes once and retries. Parallel requests share ONE
/// in-flight refresh, so the app never presents the same refresh token twice
/// (which the server would treat as theft and revoke the whole session).
class ApiClient {
  ApiClient({required this.config, required this.store, http.Client? httpClient}) : _http = httpClient ?? http.Client();

  final AppConfig config;
  final KeyValueStore store;
  final http.Client _http;

  static const refreshTokenKey = 'refresh_token';
  static const _timeout = Duration(seconds: 15);

  String? _accessToken;
  Future<bool>? _refreshInFlight;
  (String, RSAPublicKey)? _transport;

  /// Called when an authorised request fails and the session cannot be renewed.
  void Function()? onSessionExpired;

  bool get hasSession => _accessToken != null;

  // ------------------------------------------------------------------ auth

  Future<Map<String, dynamic>> register(String email, String password) async {
    final res = await _json('POST', '/api/auth/register', body: {'email': email, 'password': password}, auth: false);
    return res as Map<String, dynamic>;
  }

  Future<void> login(String email, String password, String deviceName) async {
    final res = await _json(
      'POST',
      '/api/auth/login',
      body: {'email': email, 'password': password, 'deviceName': deviceName},
      auth: false,
    );
    await _saveTokens(res as Map<String, dynamic>);
  }

  /// Uses a stored refresh token to start a new session. False when there is none or it was refused.
  Future<bool> restore() => _refresh();

  Future<Map<String, dynamic>> me() async => await _json('GET', '/api/auth/me') as Map<String, dynamic>;

  Future<List<dynamic>> sessions() async => await _json('GET', '/api/auth/sessions') as List<dynamic>;

  Future<void> logout() async {
    final refreshToken = await store.read(refreshTokenKey);
    try {
      if (_accessToken != null) {
        await _json('POST', '/api/auth/logout', body: {'refreshToken': refreshToken}, retry: false);
      }
    } finally {
      await clear();
    }
  }

  Future<void> logoutAll() async {
    try {
      await _json('POST', '/api/auth/logout-all');
    } finally {
      await clear();
    }
  }

  Future<void> health() async => _json('GET', '/health', auth: false);

  // ------------------------------------------------------------------ card vault

  Future<List<VaultCard>> cards() async {
    final rows = await _json('GET', '/api/cards') as List<dynamic>;
    return rows.map((r) => VaultCard.fromJson(r as Map<String, dynamic>)).toList();
  }

  /// Sends the card inside a secure envelope (AES-256-GCM + RSA-OAEP) and decrypts the reply.
  /// The CVV goes to the server once for the format check and is never stored anywhere.
  Future<VaultCard> addCard({
    required String pan,
    required String holder,
    required int expMonth,
    required int expYear,
    required String cvv,
  }) async {
    final envelope = SecureEnvelope.seal(
      serverKey: await _transportKey(),
      method: 'POST',
      path: '/api/cards',
      body: {'pan': pan, 'holder': holder, 'expMonth': expMonth, 'expYear': expYear, 'cvv': cvv},
    );
    try {
      final res = await _json('POST', '/api/cards', body: envelope.request);
      return VaultCard.fromJson(envelope.open(res));
    } on InvalidCipherTextException {
      throw ApiException(500, 'The server reply failed its integrity check');
    } on FormatException catch (e) {
      throw ApiException(500, e.message);
    } finally {
      envelope.wipe();
    }
  }

  Future<Charge> charge(String cardId, String amount, String currency) async {
    final res = await _json(
      'POST',
      '/api/cards/${Uri.encodeComponent(cardId)}/charge',
      body: {'amount': num.parse(amount), 'currency': currency},
    );
    return Charge.fromJson(res as Map<String, dynamic>);
  }

  Future<List<Charge>> charges(String cardId) async {
    final rows = await _json('GET', '/api/cards/${Uri.encodeComponent(cardId)}/charges') as List<dynamic>;
    return rows.map((r) => Charge.fromJson(r as Map<String, dynamic>)).toList();
  }

  Future<void> deleteCard(String cardId) async {
    await _json('DELETE', '/api/cards/${Uri.encodeComponent(cardId)}');
  }

  // ------------------------------------------------------------------ P2P payment requests

  /// Registers this device's public key (JWK, public part only). Returns the server's thumbprint.
  Future<String> registerPublicKey(Map<String, String> jwk) async {
    final res = await _json('PUT', '/api/users/me/public-key', body: {'jwk': jwk}) as Map<String, dynamic>;
    return res['thumbprint'] as String;
  }

  /// Another user's device key as the server knows it.
  Future<({String email, RSAPublicKey key, String thumbprint})> lookupPublicKey(String email) async {
    final res = await _json(
      'GET',
      '/api/users/public-key?email=${Uri.encodeQueryComponent(email.trim())}',
    ) as Map<String, dynamic>;
    return (
      email: res['email'] as String,
      key: rsaPublicKeyFromJwk(Map<String, dynamic>.from(res['jwk'] as Map)),
      thumbprint: res['thumbprint'] as String,
    );
  }

  Future<P2pRequest> sendPaymentRequest(String toEmail, Map<String, String> envelope, String signature) async {
    final res = await _json(
      'POST',
      '/api/payments/requests',
      body: {'toEmail': toEmail.trim().toLowerCase(), 'envelope': envelope, 'signature': signature},
    );
    return P2pRequest.fromJson(res as Map<String, dynamic>);
  }

  Future<List<P2pRequest>> paymentInbox() async => _requests('/api/payments/inbox');

  Future<List<P2pRequest>> paymentsSent() async => _requests('/api/payments/sent');

  Future<P2pRequest> answerPaymentRequest(String id, String status) async {
    final res = await _json('PATCH', '/api/payments/requests/${Uri.encodeComponent(id)}', body: {'status': status});
    return P2pRequest.fromJson(res as Map<String, dynamic>);
  }

  Future<List<P2pRequest>> _requests(String path) async {
    final rows = await _json('GET', path) as List<dynamic>;
    return rows.map((r) => P2pRequest.fromJson(r as Map<String, dynamic>)).toList();
  }

  // ------------------------------------------------------------------ security center

  /// The caller's last 100 security events (newest first), recorded by the server.
  Future<List<Map<String, dynamic>>> auditLog() async =>
      (await _json('GET', '/api/audit') as List<dynamic>).cast<Map<String, dynamic>>();

  // ------------------------------------------------------------------ offline pay

  /// The server's ES256 public key for offline tokens (JWK "offline" from /api/keys).
  Future<Map<String, dynamic>> offlineKeyJwk() async {
    final keys = await _json('GET', '/api/keys', auth: false) as Map<String, dynamic>;
    final jwk = keys['offline'];
    if (jwk is! Map) throw ApiException(500, 'The server has no offline key');
    return Map<String, dynamic>.from(jwk);
  }

  /// Returns the token row plus "token" (the signed JWT): the only time the server sends it.
  Future<Map<String, dynamic>> issueOfflineToken({
    required String limit,
    required String currency,
    required int ttlMinutes,
    required String cardId,
  }) async => await _json(
    'POST',
    '/api/offline/tokens',
    body: {'amountLimit': num.parse(limit), 'currency': currency, 'ttlMinutes': ttlMinutes, 'cardId': cardId},
  ) as Map<String, dynamic>;

  Future<List<Map<String, dynamic>>> offlineTokens() async =>
      (await _json('GET', '/api/offline/tokens') as List<dynamic>).cast<Map<String, dynamic>>();

  Future<Map<String, dynamic>> revokeOfflineToken(String jti) async =>
      await _json('DELETE', '/api/offline/tokens/${Uri.encodeComponent(jti)}') as Map<String, dynamic>;

  Future<Map<String, dynamic>> redeemOfflineToken(String token, String amount, String merchant) async => await _json(
    'POST',
    '/api/offline/redeem',
    body: {'token': token, 'amount': num.parse(amount), 'merchant': merchant},
  ) as Map<String, dynamic>;

  // ------------------------------------------------------------------ crypto playground

  /// The current access token, for the JWT lab only. It lives in memory and is never stored.
  String? get accessToken => _accessToken;

  /// The server's RS256 token-signing public key (JWK "jwt" from /api/keys).
  Future<RSAPublicKey> jwtSigningKey() async {
    final keys = await _json('GET', '/api/keys', auth: false) as Map<String, dynamic>;
    final jwk = keys['jwt'];
    if (jwk is! Map<String, dynamic>) throw ApiException(500, 'The server has no JWT key');
    return rsaPublicKeyFromJwk(jwk);
  }

  /// Sends [token] to a protected endpoint exactly as given (no refresh, no retry) and returns the
  /// HTTP status, so the attack lab can show what the real server does with a forged token.
  Future<int> probeToken(String token) async {
    final req = http.Request('GET', config.uri('/api/auth/me'))
      ..headers['Accept'] = 'application/json'
      ..headers['Authorization'] = 'Bearer $token';
    try {
      final res = await _http.send(req).timeout(_timeout);
      await res.stream.drain<void>();
      return res.statusCode;
    } on TimeoutException {
      throw ApiException(0, 'The server at ${config.baseUrl} did not answer in time');
    } on http.ClientException {
      throw ApiException(0, 'Cannot reach the server at ${config.baseUrl}');
    }
  }

  /// The server's RSA transport key from /api/keys, cached per server URL.
  Future<RSAPublicKey> _transportKey() async {
    final cached = _transport;
    if (cached != null && cached.$1 == config.baseUrl) return cached.$2;
    final keys = await _json('GET', '/api/keys', auth: false) as Map<String, dynamic>;
    final jwk = keys['transport'];
    if (jwk is! Map<String, dynamic>) throw ApiException(500, 'The server has no transport key');
    final key = rsaPublicKeyFromJwk(jwk);
    _transport = (config.baseUrl, key);
    return key;
  }

  Future<void> clear() async {
    _accessToken = null;
    await store.delete(refreshTokenKey);
  }

  // ------------------------------------------------------------------ plumbing

  Future<dynamic> _json(String method, String path, {Object? body, bool auth = true, bool retry = true}) async {
    var res = await _send(method, path, body, auth);
    if (auth && retry && res.statusCode == 401) {
      if (await _refresh()) {
        res = await _send(method, path, body, auth);
      } else {
        onSessionExpired?.call();
      }
    }

    dynamic decoded;
    if (res.body.isNotEmpty) {
      try {
        decoded = jsonDecode(res.body);
      } on FormatException {
        decoded = null;
      }
    }
    if (res.statusCode >= 200 && res.statusCode < 300) {
      return decoded;
    }
    final message = decoded is Map && decoded['error'] is String
        ? decoded['error'] as String
        : 'Request failed (${res.statusCode})';
    throw ApiException(res.statusCode, message);
  }

  Future<http.Response> _send(String method, String path, Object? body, bool auth) async {
    final req = http.Request(method, config.uri(path));
    req.headers['Accept'] = 'application/json';
    if (body != null) {
      req.headers['Content-Type'] = 'application/json';
      req.body = jsonEncode(body);
    }
    final token = _accessToken;
    if (auth && token != null) {
      req.headers['Authorization'] = 'Bearer $token';
    }
    try {
      final streamed = await _http.send(req).timeout(_timeout);
      return await http.Response.fromStream(streamed).timeout(_timeout);
    } on TimeoutException {
      throw ApiException(0, 'The server at ${config.baseUrl} did not answer in time');
    } on http.ClientException {
      throw ApiException(0, 'Cannot reach the server at ${config.baseUrl}');
    } on Exception catch (e) {
      // TLS failures (HandshakeException on mobile/desktop) are not ClientExceptions.
      final text = e.toString();
      if (text.contains('CERTIFICATE_VERIFY_FAILED') || text.contains('Handshake')) {
        throw ApiException(
          0,
          config.certificatePin == null
              ? 'The server certificate is not trusted. Pin its fingerprint in Settings.'
              : 'The server certificate does not match the pinned fingerprint. Connection refused.',
        );
      }
      throw ApiException(0, 'Cannot reach the server at ${config.baseUrl}');
    }
  }

  Future<bool> _refresh() {
    return _refreshInFlight ??= _doRefresh().whenComplete(() => _refreshInFlight = null);
  }

  Future<bool> _doRefresh() async {
    final refreshToken = await store.read(refreshTokenKey);
    if (refreshToken == null) return false;
    final res = await _send('POST', '/api/auth/refresh', {'refreshToken': refreshToken}, false);
    if (res.statusCode == 200) {
      await _saveTokens(jsonDecode(res.body) as Map<String, dynamic>);
      return true;
    }
    if (res.statusCode == 400 || res.statusCode == 401) {
      await clear(); // used, revoked or expired: it will never work again
    }
    return false;
  }

  Future<void> _saveTokens(Map<String, dynamic> tokens) async {
    _accessToken = tokens['accessToken'] as String;
    await store.write(refreshTokenKey, tokens['refreshToken'] as String);
  }
}
