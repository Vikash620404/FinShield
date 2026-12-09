import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Cryptographically secure random bytes from the OS (`Random.secure()`), via a Fortuna generator.
class SecureBytes {
  SecureBytes._();

  static final Random _os = Random.secure();

  static Uint8List get(int length) => Uint8List.fromList(List<int>.generate(length, (_) => _os.nextInt(256)));

  /// A PointyCastle SecureRandom seeded from the OS, for RSA-OAEP padding.
  static SecureRandom pointyRandom() => FortunaRandom()..seed(KeyParameter(get(32)));
}

/// AES-256-GCM with a 128-bit tag. The ciphertext returned includes the tag (same layout as Java).
class AesGcm {
  AesGcm._();

  static Uint8List encrypt(Uint8List key, Uint8List iv, Uint8List plaintext, Uint8List aad) =>
      _run(true, key, iv, plaintext, aad);

  /// Throws [InvalidCipherTextException] if anything was changed.
  static Uint8List decrypt(Uint8List key, Uint8List iv, Uint8List ciphertext, Uint8List aad) =>
      _run(false, key, iv, ciphertext, aad);

  static Uint8List _run(bool encrypt, Uint8List key, Uint8List iv, Uint8List input, Uint8List aad) {
    final cipher = GCMBlockCipher(AESEngine())..init(encrypt, AEADParameters(KeyParameter(key), 128, iv, aad));
    return cipher.process(input);
  }
}

/// Reads an RSA public key published as a JWK ({"kty":"RSA","n":...,"e":...}).
RSAPublicKey rsaPublicKeyFromJwk(Map<String, dynamic> jwk) {
  if (jwk['kty'] != 'RSA' || jwk['n'] is! String || jwk['e'] is! String) {
    throw const FormatException('Not an RSA JWK');
  }
  return RSAPublicKey(_b64urlToBigInt(jwk['n'] as String), _b64urlToBigInt(jwk['e'] as String));
}

BigInt _b64urlToBigInt(String value) {
  final bytes = base64Url.decode(base64Url.normalize(value));
  var result = BigInt.zero;
  for (final b in bytes) {
    result = (result << 8) | BigInt.from(b);
  }
  return result;
}

/// The secure envelope from the design doc (section 5), built on this device:
///
/// 1. a fresh random AES-256 key and a fresh random 12-byte IV,
/// 2. AES-GCM over `{ts, nonce, body}` with AAD = "METHOD /path",
/// 3. the AES key wrapped with the server's RSA transport key (RSA-OAEP).
///
/// Only the server's private key can unwrap it; the timestamp and nonce stop replays, and the
/// AAD stops the envelope from being sent to a different endpoint. Keep the envelope to
/// [open] the encrypted response, which uses the same AES key.
class SecureEnvelope {
  SecureEnvelope._(this.request, this._key, this._aad);

  /// JSON body to send: {"secure": {v, kid, k, iv, ct}}.
  final Map<String, dynamic> request;
  final Uint8List _key;
  final String _aad;

  static SecureEnvelope seal({
    required RSAPublicKey serverKey,
    required String method,
    required String path,
    required Map<String, dynamic> body,
    DateTime? now,
  }) {
    final aad = '$method $path';
    final key = SecureBytes.get(32);
    final iv = SecureBytes.get(12); // never reused: new for every message
    final plain = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'ts': (now ?? DateTime.now()).millisecondsSinceEpoch,
          'nonce': base64Url.encode(SecureBytes.get(18)),
          'body': body,
        }),
      ),
    );
    final ct = AesGcm.encrypt(key, iv, plain, Uint8List.fromList(utf8.encode(aad)));
    plain.fillRange(0, plain.length, 0);

    final oaep = OAEPEncoding.withSHA1(RSAEngine())
      ..init(true, ParametersWithRandom(PublicKeyParameter<RSAPublicKey>(serverKey), SecureBytes.pointyRandom()));
    final wrapped = oaep.process(key);

    return SecureEnvelope._(
      {
        'secure': {
          'v': 1,
          'kid': 'transport',
          'k': base64.encode(wrapped),
          'iv': base64.encode(iv),
          'ct': base64.encode(ct),
        },
      },
      key,
      aad,
    );
  }

  /// Decrypts the server's {"secure": {iv, ct}} response, then wipes the AES key.
  Map<String, dynamic> open(Object? response) {
    try {
      if (response is! Map || response['secure'] is! Map) {
        throw const FormatException('The server did not send an encrypted response');
      }
      final secure = response['secure'] as Map;
      final plain = AesGcm.decrypt(
        _key,
        base64.decode(secure['iv'] as String),
        base64.decode(secure['ct'] as String),
        Uint8List.fromList(utf8.encode('$_aad|response')),
      );
      return jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
    } finally {
      wipe();
    }
  }

  void wipe() => _key.fillRange(0, _key.length, 0);
}
