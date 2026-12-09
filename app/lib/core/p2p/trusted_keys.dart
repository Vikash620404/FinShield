import 'dart:convert';

import '../secure_store.dart';

/// How much a sender's key can be trusted.
enum KeyTrust {
  /// The thumbprint matches one scanned from that person's QR code in person.
  verifiedInPerson,

  /// Seen before with the same key, never checked in person.
  known,

  /// First time we see this person: remembered from now on ("trust on first use").
  firstSeen,

  /// DIFFERENT from the key we saw before: a new phone, or someone in the middle.
  changed,
}

/// The keys this device has seen for other people (email → thumbprint), kept in secure storage.
/// It is what lets the app notice when the server suddenly hands out a different key for someone.
class TrustedKeys {
  TrustedKeys(this.store, this.userId);

  final KeyValueStore store;
  final String userId;

  String get _storeKey => 'p2p_contacts_$userId';

  Future<Map<String, dynamic>> _all() async {
    final raw = await store.read(_storeKey);
    if (raw == null) return {};
    try {
      return Map<String, dynamic>.from(jsonDecode(raw) as Map);
    } on FormatException {
      return {};
    }
  }

  Future<void> _save(Map<String, dynamic> all) => store.write(_storeKey, jsonEncode(all));

  /// Checks [thumbprint] for [email] and remembers it the first time.
  Future<KeyTrust> check(String email, String thumbprint) async {
    final all = await _all();
    final e = email.toLowerCase();
    final entry = all[e];
    if (entry is! Map) {
      all[e] = {'thumbprint': thumbprint, 'verified': false};
      await _save(all);
      return KeyTrust.firstSeen;
    }
    if (entry['thumbprint'] != thumbprint) return KeyTrust.changed;
    return entry['verified'] == true ? KeyTrust.verifiedInPerson : KeyTrust.known;
  }

  /// Read-only version of [check] for lists (does not remember anything new).
  Future<KeyTrust> peek(String email, String thumbprint) async {
    final entry = (await _all())[email.toLowerCase()];
    if (entry is! Map) return KeyTrust.firstSeen;
    if (entry['thumbprint'] != thumbprint) return KeyTrust.changed;
    return entry['verified'] == true ? KeyTrust.verifiedInPerson : KeyTrust.known;
  }

  /// After scanning someone's QR code: this is their real key.
  Future<void> markVerified(String email, String thumbprint) async {
    final all = await _all();
    all[email.toLowerCase()] = {'thumbprint': thumbprint, 'verified': true};
    await _save(all);
  }
}
