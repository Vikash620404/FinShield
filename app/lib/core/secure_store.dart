import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Small key-value interface so the session logic can be unit-tested with an
/// in-memory store instead of the platform keystore.
abstract class KeyValueStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
}

/// Values kept in Android Keystore-backed storage / the iOS Keychain.
/// Holds the refresh token, last email and server URL. The access token is
/// never stored: it lives in memory only.
class SecureStore implements KeyValueStore {
  static const _storage = FlutterSecureStorage(
    iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
  );

  @override
  Future<String?> read(String key) => _storage.read(key: key);

  @override
  Future<void> write(String key, String value) => _storage.write(key: key, value: value);

  @override
  Future<void> delete(String key) => _storage.delete(key: key);
}
