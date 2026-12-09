import 'dart:convert';
import 'dart:isolate';

import '../crypto/rsa.dart';
import '../secure_store.dart';

/// This device's RSA-2048 key pair for P2P requests, one per signed-in user. The private key is kept
/// only in secure storage (Android Keystore-backed / iOS Keychain) and never leaves the device.
class DeviceKeys {
  DeviceKeys(this.store);

  final KeyValueStore store;

  static String _key(String userId) => 'p2p_device_key_$userId';

  Future<RsaKeys?> load(String userId) async {
    final raw = await store.read(_key(userId));
    if (raw == null) return null;
    try {
      return RsaLab.privateFromJson(jsonDecode(raw) as Map<String, dynamic>);
    } on FormatException {
      return null;
    }
  }

  /// Loads the key pair, or makes a new one (a few seconds, off the UI thread) and saves it.
  Future<RsaKeys> loadOrCreate(String userId) async {
    final existing = await load(userId);
    if (existing != null) return existing;
    final keys = await Isolate.run(() => RsaLab.generate(2048));
    await store.write(_key(userId), jsonEncode(RsaLab.privateToJson(keys)));
    return keys;
  }
}
