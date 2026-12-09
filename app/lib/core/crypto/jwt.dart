import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'bytes.dart';
import 'rsa.dart';

/// A JWT split into its parts. Decoding is not verifying: anyone can read a JWT.
class DecodedJwt {
  DecodedJwt._(this.raw, this.header, this.payload, this.signature, this.signingInput);

  factory DecodedJwt.parse(String token) {
    final parts = token.trim().split('.');
    if (parts.length != 3) throw const FormatException('A JWT has 3 parts separated by dots');
    try {
      final header = jsonDecode(utf8.decode(Bytes.fromB64url(parts[0]))) as Map<String, dynamic>;
      final payload = jsonDecode(utf8.decode(Bytes.fromB64url(parts[1]))) as Map<String, dynamic>;
      final sig = parts[2].isEmpty ? Uint8List(0) : Bytes.fromB64url(parts[2]);
      return DecodedJwt._(token.trim(), header, payload, sig, Bytes.utf8Bytes('${parts[0]}.${parts[1]}'));
    } on FormatException {
      throw const FormatException('Header or payload is not base64url JSON');
    } on TypeError {
      throw const FormatException('Header and payload must be JSON objects');
    }
  }

  final String raw;
  final Map<String, dynamic> header;
  final Map<String, dynamic> payload;
  final Uint8List signature;
  final Uint8List signingInput;

  String? get alg => header['alg'] as String?;

  DateTime? _time(String claim) {
    final v = payload[claim];
    return v is num ? DateTime.fromMillisecondsSinceEpoch((v * 1000).round()) : null;
  }

  DateTime? get expiresAt => _time('exp');
  DateTime? get issuedAt => _time('iat');
}

class JwtCheck {
  const JwtCheck.ok([this.reason = 'Signature, algorithm and expiry are valid']) : accepted = true;
  const JwtCheck.rejected(this.reason) : accepted = false;

  final bool accepted;
  final String reason;
}

/// How FinShield verifies: the algorithm is fixed to RS256 and never read from the token's header
/// as a choice, the key type is RSA, `exp` is required (30 s clock skew), and issuer / audience must match.
class StrictJwtVerifier {
  StrictJwtVerifier(this.key, {this.issuer, this.audience, this.skew = const Duration(seconds: 30)});

  final RSAPublicKey key;
  final String? issuer;
  final String? audience;
  final Duration skew;

  JwtCheck verify(String token, {DateTime? now}) {
    final DecodedJwt jwt;
    try {
      jwt = DecodedJwt.parse(token);
    } on FormatException catch (e) {
      return JwtCheck.rejected(e.message);
    }
    if (jwt.alg != 'RS256') return JwtCheck.rejected('Algorithm "${jwt.alg}" is not allowed; only RS256 is');
    if (!RsaLab.verify(key, jwt.signingInput, jwt.signature)) return const JwtCheck.rejected('Bad signature');
    final exp = jwt.expiresAt;
    if (exp == null) return const JwtCheck.rejected('No expiry (exp) claim');
    if ((now ?? DateTime.now()).isAfter(exp.add(skew))) return const JwtCheck.rejected('Token has expired');
    if (issuer != null && jwt.payload['iss'] != issuer) return const JwtCheck.rejected('Wrong issuer');
    if (audience != null) {
      final aud = jwt.payload['aud'];
      final ok = aud == audience || (aud is List && aud.contains(audience));
      if (!ok) return const JwtCheck.rejected('Wrong audience');
    }
    return const JwtCheck.ok();
  }
}

/// The classic broken verifier, for the attack lab only: it trusts the token's own `alg` header,
/// treats "none" as valid, uses the public key text as an HMAC secret for HS256, and ignores `exp`.
class NaiveJwtVerifier {
  NaiveJwtVerifier(this.key);

  final RSAPublicKey key;

  JwtCheck verify(String token) {
    final DecodedJwt jwt;
    try {
      jwt = DecodedJwt.parse(token);
    } on FormatException catch (e) {
      return JwtCheck.rejected(e.message);
    }
    switch (jwt.alg?.toLowerCase()) {
      case 'none':
        return const JwtCheck.ok('Accepted: header says alg "none", so nothing was checked');
      case 'hs256':
        final expected = JwtTools.hmac(Bytes.utf8Bytes(RsaLab.toPem(key)), jwt.signingInput);
        return _equal(expected, jwt.signature)
            ? const JwtCheck.ok('Accepted: HMAC with the public key as the secret matched')
            : const JwtCheck.rejected('HMAC mismatch');
      case 'rs256':
        return RsaLab.verify(key, jwt.signingInput, jwt.signature)
            ? const JwtCheck.ok('Accepted: RS256 signature valid (expiry not checked)')
            : const JwtCheck.rejected('Bad signature');
      default:
        return JwtCheck.rejected('Unknown algorithm ${jwt.alg}');
    }
  }

  static bool _equal(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

/// Builds tokens for the labs.
class JwtTools {
  JwtTools._();

  static String _part(Map<String, dynamic> json) => Bytes.b64url(utf8.encode(jsonEncode(json)));

  static Uint8List hmac(Uint8List secret, Uint8List data) {
    final mac = HMac(SHA256Digest(), 64)..init(KeyParameter(secret));
    return mac.process(data);
  }

  static String unsigned(Map<String, dynamic> payload) => '${_part({'alg': 'none', 'typ': 'JWT'})}.${_part(payload)}.';

  static String hs256(Uint8List secret, Map<String, dynamic> payload, {Map<String, dynamic>? header}) {
    final input = '${_part(header ?? {'alg': 'HS256', 'typ': 'JWT'})}.${_part(payload)}';
    return '$input.${Bytes.b64url(hmac(secret, Bytes.utf8Bytes(input)))}';
  }

  static String rs256(RSAPrivateKey key, Map<String, dynamic> payload, {String kid = 'demo'}) {
    final input = '${_part({'alg': 'RS256', 'typ': 'JWT', 'kid': kid})}.${_part(payload)}';
    return '$input.${Bytes.b64url(RsaLab.sign(key, Bytes.utf8Bytes(input)))}';
  }

  /// Same header and signature, new payload: what an attacker who edits the claims produces.
  static String withPayload(String token, Map<String, dynamic> payload) {
    final parts = token.split('.');
    return '${parts[0]}.${_part(payload)}.${parts[2]}';
  }

  static int nowSeconds([DateTime? now]) => (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
}
