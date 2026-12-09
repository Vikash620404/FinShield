import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'bytes.dart';
import 'hybrid.dart' show SecureBytes;

/// ECDSA on P-256 with SHA-256 (JWS "ES256"): what the server signs offline payment tokens with.
class EcLab {
  EcLab._();

  static final ECDomainParameters p256 = ECDomainParameters('secp256r1');

  /// Public key from a JWK {"kty":"EC","crv":"P-256","x":...,"y":...}.
  static ECPublicKey publicKeyFromJwk(Map<String, dynamic> jwk) {
    if (jwk['kty'] != 'EC' || jwk['crv'] != 'P-256' || jwk['x'] is! String || jwk['y'] is! String) {
      throw const FormatException('Not a P-256 EC JWK');
    }
    if (jwk.containsKey('d')) throw const FormatException('JWK contains a private key');
    final x = Bytes.toBigInt(Bytes.fromB64url(jwk['x'] as String));
    final y = Bytes.toBigInt(Bytes.fromB64url(jwk['y'] as String));
    final point = p256.curve.createPoint(x, y);
    return ECPublicKey(point, p256);
  }

  static Map<String, String> toJwk(ECPublicKey key) => {
    'kty': 'EC',
    'crv': 'P-256',
    'x': Bytes.b64url(_pad32(Bytes.fromBigInt(key.Q!.x!.toBigInteger()!))),
    'y': Bytes.b64url(_pad32(Bytes.fromBigInt(key.Q!.y!.toBigInteger()!))),
  };

  /// Verifies a JWS ES256 signature: 64 bytes, R then S, each 32 bytes big-endian.
  static bool verify(ECPublicKey key, Uint8List data, Uint8List signature) {
    if (signature.length != 64) return false;
    final r = Bytes.toBigInt(signature.sublist(0, 32));
    final s = Bytes.toBigInt(signature.sublist(32));
    final signer = ECDSASigner(SHA256Digest())..init(false, PublicKeyParameter<ECPublicKey>(key));
    try {
      return signer.verifySignature(data, ECSignature(r, s));
    } catch (_) {
      return false;
    }
  }

  /// Signs in JWS format (used by tests and the attack demos; the app never holds the server key).
  static Uint8List sign(ECPrivateKey key, Uint8List data) {
    final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
      ..init(true, PrivateKeyParameter<ECPrivateKey>(key)); // deterministic k (RFC 6979)
    final sig = signer.generateSignature(data) as ECSignature;
    return Uint8List.fromList([..._pad32(Bytes.fromBigInt(sig.r)), ..._pad32(Bytes.fromBigInt(sig.s))]);
  }

  static AsymmetricKeyPair<ECPublicKey, ECPrivateKey> generate() {
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(ECKeyGeneratorParameters(p256), SecureBytes.pointyRandom()));
    final pair = gen.generateKeyPair();
    return AsymmetricKeyPair(pair.publicKey, pair.privateKey);
  }

  static Uint8List _pad32(Uint8List b) {
    if (b.length >= 32) return Uint8List.sublistView(b, b.length - 32);
    return Uint8List(32)..setAll(32 - b.length, b);
  }
}
