import 'package:flutter/foundation.dart';

import 'secure_store.dart';

/// Where the backend lives. Defaults depend on where the app runs:
/// Android emulator -> 10.0.2.2 (the host PC), everything else -> localhost.
class AppConfig extends ChangeNotifier {
  AppConfig(this._store);

  static const _key = 'server_url';
  static const _pinKey = 'cert_pin_sha256';
  final KeyValueStore _store;
  late String _baseUrl = defaultBaseUrl();
  String? _pin;

  String get baseUrl => _baseUrl;

  bool get usesHttps => _baseUrl.startsWith('https://');

  /// SHA-256 of the server certificate (64 lowercase hex chars) when pinning is on, else null.
  String? get certificatePin => _pin;

  static String defaultBaseUrl() {
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      return 'http://10.0.2.2:8080';
    }
    return 'http://localhost:8080';
  }

  Future<void> load() async {
    final saved = await _store.read(_key);
    if (saved != null && validate(saved) == null) {
      _baseUrl = saved;
    }
    final pin = await _store.read(_pinKey);
    _pin = pin != null && normalisePin(pin) != null ? normalisePin(pin) : null;
  }

  /// Sets (or with null / empty, clears) the pinned certificate fingerprint.
  Future<void> setCertificatePin(String? pin) async {
    if (pin == null || pin.trim().isEmpty) {
      _pin = null;
      await _store.delete(_pinKey);
    } else {
      final n = normalisePin(pin);
      if (n == null) throw ArgumentError('A SHA-256 fingerprint is 64 hex characters (colons allowed)');
      _pin = n;
      await _store.write(_pinKey, n);
    }
    notifyListeners();
  }

  /// Accepts "AB:CD:..." or "abcd..." and returns 64 lowercase hex chars, or null if it is not a SHA-256.
  static String? normalisePin(String pin) {
    final hex = pin.replaceAll(RegExp(r'[\s:]'), '').toLowerCase();
    return RegExp(r'^[0-9a-f]{64}$').hasMatch(hex) ? hex : null;
  }

  Future<void> setBaseUrl(String url) async {
    final error = validate(url);
    if (error != null) throw ArgumentError(error);
    _baseUrl = _normalise(url);
    await _store.write(_key, _baseUrl);
    notifyListeners();
  }

  Future<void> resetBaseUrl() async {
    _baseUrl = defaultBaseUrl();
    await _store.delete(_key);
    notifyListeners();
  }

  Uri uri(String path) => Uri.parse('$_baseUrl$path');

  /// Returns an error message, or null when the URL is usable.
  static String? validate(String url) {
    final u = Uri.tryParse(url.trim());
    if (u == null || (u.scheme != 'http' && u.scheme != 'https') || u.host.isEmpty) {
      return 'Enter a URL like http://10.0.2.2:8080';
    }
    return null;
  }

  static String _normalise(String url) {
    var u = url.trim();
    while (u.endsWith('/')) {
      u = u.substring(0, u.length - 1);
    }
    return u;
  }
}
