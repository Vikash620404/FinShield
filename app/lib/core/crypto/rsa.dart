import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'bytes.dart';
import 'hybrid.dart' show SecureBytes, rsaPublicKeyFromJwk;

class RsaKeys {
  RsaKeys(this.publicKey, this.privateKey);

  final RSAPublicKey publicKey;
  final RSAPrivateKey privateKey;

  int get bits => publicKey.modulus!.bitLength;
}

/// RSA for the playground: OAEP encryption and PKCS#1 v1.5 SHA-256 signatures (same as RS256).
class RsaLab {
  RsaLab._();

  /// 2048-bit by default. Slow in pure Dart: run it with Isolate.run from the UI.
  static RsaKeys generate([int bits = 2048]) {
    final gen = RSAKeyGenerator()
      ..init(ParametersWithRandom(RSAKeyGeneratorParameters(BigInt.from(65537), bits, 64), SecureBytes.pointyRandom()));
    final pair = gen.generateKeyPair();
    return RsaKeys(pair.publicKey, pair.privateKey);
  }

  /// RSA-OAEP (SHA-1, as the server uses). Max message for 2048-bit keys: 214 bytes.
  static Uint8List encrypt(RSAPublicKey key, Uint8List message) {
    final oaep = OAEPEncoding.withSHA1(RSAEngine())
      ..init(true, ParametersWithRandom(PublicKeyParameter<RSAPublicKey>(key), SecureBytes.pointyRandom()));
    return oaep.process(message);
  }

  /// Throws if the ciphertext was not made for this key or was changed.
  static Uint8List decrypt(RSAPrivateKey key, Uint8List ciphertext) {
    final oaep = OAEPEncoding.withSHA1(RSAEngine())..init(false, PrivateKeyParameter<RSAPrivateKey>(key));
    return oaep.process(ciphertext);
  }

  static int maxOaepBytes(RSAPublicKey key) => (key.modulus!.bitLength + 7) ~/ 8 - 2 * 20 - 2;

  static Uint8List sign(RSAPrivateKey key, Uint8List data) {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(key));
    return signer.generateSignature(data).bytes;
  }

  static bool verify(RSAPublicKey key, Uint8List data, Uint8List signature) {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(false, PublicKeyParameter<RSAPublicKey>(key));
    try {
      return signer.verifySignature(data, RSASignature(signature));
    } on ArgumentError {
      return false;
    }
  }

  /// Public key as a JWK (what /api/keys publishes).
  static Map<String, String> toJwk(RSAPublicKey key, {String? kid}) => {
    'kty': 'RSA',
    'n': Bytes.b64url(Bytes.fromBigInt(key.modulus!)),
    'e': Bytes.b64url(Bytes.fromBigInt(key.exponent!)),
    'kid': ?kid,
  };

  static RSAPublicKey fromJwk(Map<String, dynamic> jwk) => rsaPublicKeyFromJwk(jwk);

  /// RFC 7638 JWK thumbprint (SHA-256, base64url): the same value the server computes with Nimbus.
  static String thumbprint(RSAPublicKey key) {
    final jwk = toJwk(key);
    final canonical = '{"e":"${jwk['e']}","kty":"RSA","n":"${jwk['n']}"}';
    return Bytes.b64url(SHA256Digest().process(Bytes.utf8Bytes(canonical)));
  }

  /// A thumbprint shown to people: first 80 bits as hex in groups of 4, e.g. "3F2A 91C0 7B4E D2A8 10FF".
  static String displayThumbprint(String thumbprint) {
    final hex = Bytes.hex(Bytes.fromB64url(thumbprint)).substring(0, 20).toUpperCase();
    return hex.replaceAllMapped(RegExp(r'.{4}'), (m) => '${m[0]} ').trim();
  }

  /// Private key as JSON for secure storage (never sent anywhere).
  static Map<String, String> privateToJson(RsaKeys keys) => {
    'n': keys.privateKey.modulus!.toString(),
    'e': keys.publicKey.exponent!.toString(),
    'd': keys.privateKey.privateExponent!.toString(),
    'p': keys.privateKey.p!.toString(),
    'q': keys.privateKey.q!.toString(),
  };

  static RsaKeys privateFromJson(Map<String, dynamic> j) {
    final n = BigInt.parse(j['n'] as String), e = BigInt.parse(j['e'] as String);
    return RsaKeys(
      RSAPublicKey(n, e),
      RSAPrivateKey(n, BigInt.parse(j['d'] as String), BigInt.parse(j['p'] as String), BigInt.parse(j['q'] as String)),
    );
  }

  /// SHA-256 of the modulus, short: a human-checkable key fingerprint.
  static String fingerprint(RSAPublicKey key) {
    final d = SHA256Digest().process(Bytes.fromBigInt(key.modulus!));
    return Bytes.hex(d).substring(0, 16).replaceAllMapped(RegExp(r'.{4}'), (m) => '${m[0]} ').trim();
  }

  /// The public key as an SPKI PEM ("-----BEGIN PUBLIC KEY-----"). Used by the algorithm-confusion
  /// attack, where a naive server uses exactly this text as an HMAC secret.
  static String toPem(RSAPublicKey key) {
    final rsaKey = _seq([_int(key.modulus!), _int(key.exponent!)]);
    final algId = _seq([
      [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01], // OID rsaEncryption
      [0x05, 0x00], // NULL
    ]);
    final spki = _seq([
      algId,
      _tlv(0x03, [0x00, ...rsaKey]),
    ]);
    final b64 = base64.encode(spki);
    final lines = [
      for (var i = 0; i < b64.length; i += 64) b64.substring(i, i + 64 > b64.length ? b64.length : i + 64),
    ];
    return '-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n';
  }

  static List<int> _int(BigInt v) {
    var b = Bytes.fromBigInt(v).toList();
    if (b.first & 0x80 != 0) b = [0, ...b];
    return _tlv(0x02, b);
  }

  static List<int> _seq(List<List<int>> parts) => _tlv(0x30, [for (final p in parts) ...p]);

  static List<int> _tlv(int tag, List<int> value) {
    final len = value.length;
    final lenBytes = len < 0x80
        ? [len]
        : () {
            final l = Bytes.fromBigInt(BigInt.from(len));
            return [0x80 | l.length, ...l];
          }();
    return [tag, ...lenBytes, ...value];
  }
}
