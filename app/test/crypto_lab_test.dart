import 'dart:typed_data';

import 'package:finshield/core/crypto/aes.dart';
import 'package:finshield/core/crypto/attacks.dart';
import 'package:finshield/core/crypto/bytes.dart';
import 'package:finshield/core/crypto/jwt.dart';
import 'package:finshield/core/crypto/rsa.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late RsaKeys keys;
  late RsaKeys other;

  setUpAll(() {
    keys = RsaLab.generate(2048);
    other = RsaLab.generate(1024);
  });

  group('AES', () {
    final msg = Bytes.utf8Bytes('Pay 100 INR to Ada for lunch');

    for (final mode in AesMode.values) {
      test('${mode.name} round trip', () {
        final key = AesLab.newKey(), iv = AesLab.newIv(mode);
        final r = AesLab.encrypt(mode, key, iv, msg);
        final open = AesLab.decrypt(mode, key, iv, r.ciphertext);
        expect(open.refused, isFalse);
        expect(open.plaintext, msg);
      });
    }

    test('tampered GCM ciphertext is refused', () {
      final key = AesLab.newKey(), iv = AesLab.newIv(AesMode.gcm);
      final r = AesLab.encrypt(AesMode.gcm, key, iv, msg);
      final open = AesLab.decrypt(AesMode.gcm, key, iv, AesLab.tamper(r.ciphertext, index: 3));
      expect(open.refused, isTrue);
      expect(open.plaintext, isNull);
    });

    test('tampered CBC ciphertext silently returns changed data', () {
      final key = AesLab.newKey(), iv = AesLab.newIv(AesMode.cbc);
      final r = AesLab.encrypt(AesMode.cbc, key, iv, msg);
      final open = AesLab.decrypt(AesMode.cbc, key, iv, AesLab.tamper(r.ciphertext, index: 3));
      expect(open.refused, isFalse);
      expect(open.plaintext, isNot(msg));
    });

    test('same text encrypts differently with a fresh IV', () {
      final key = AesLab.newKey();
      final a = AesLab.encrypt(AesMode.gcm, key, AesLab.newIv(AesMode.gcm), msg);
      final b = AesLab.encrypt(AesMode.gcm, key, AesLab.newIv(AesMode.gcm), msg);
      expect(Bytes.hex(a.ciphertext), isNot(Bytes.hex(b.ciphertext)));
    });
  });

  group('RSA', () {
    test('OAEP round trip, and a different key cannot decrypt', () {
      final ct = RsaLab.encrypt(keys.publicKey, Bytes.utf8Bytes('hello'));
      expect(RsaLab.decrypt(keys.privateKey, ct), Bytes.utf8Bytes('hello'));
      expect(() => RsaLab.decrypt(other.privateKey, ct), throwsA(anything));
    });

    test('signature verifies; changed data or another key fails', () {
      final data = Bytes.utf8Bytes('amount=100');
      final sig = RsaLab.sign(keys.privateKey, data);
      expect(RsaLab.verify(keys.publicKey, data, sig), isTrue);
      expect(RsaLab.verify(keys.publicKey, Bytes.utf8Bytes('amount=100000'), sig), isFalse);
      expect(RsaLab.verify(other.publicKey, data, sig), isFalse);
    });

    test('JWK export / import keeps the key', () {
      final back = RsaLab.fromJwk(RsaLab.toJwk(keys.publicKey));
      expect(back.modulus, keys.publicKey.modulus);
      expect(back.exponent, keys.publicKey.exponent);
    });

    test('PEM export is valid SPKI', () {
      final pem = RsaLab.toPem(keys.publicKey);
      expect(pem, startsWith('-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'));
    });
  });

  group('JWT', () {
    Map<String, dynamic> claims({int expIn = 900}) => {
      'sub': 'u1',
      'iss': 'finshield-auth',
      'aud': 'finshield-app',
      'exp': JwtTools.nowSeconds() + expIn,
    };

    test('decode shows header and payload', () {
      final t = JwtTools.rs256(keys.privateKey, claims());
      final d = DecodedJwt.parse(t);
      expect(d.alg, 'RS256');
      expect(d.payload['sub'], 'u1');
      expect(d.expiresAt!.isAfter(DateTime.now()), isTrue);
    });

    test('strict verifier accepts a valid RS256 token', () {
      final v = StrictJwtVerifier(keys.publicKey, issuer: 'finshield-auth', audience: 'finshield-app');
      expect(v.verify(JwtTools.rs256(keys.privateKey, claims())).accepted, isTrue);
    });

    test('strict verifier rejects none, HS256 confusion, expired, bad signature, tampered payload', () {
      final v = StrictJwtVerifier(keys.publicKey);
      final pem = Bytes.utf8Bytes(RsaLab.toPem(keys.publicKey));
      final valid = JwtTools.rs256(keys.privateKey, claims());
      expect(v.verify(JwtTools.unsigned(claims())).accepted, isFalse);
      expect(v.verify(JwtTools.hs256(pem, claims())).accepted, isFalse);
      expect(v.verify(JwtTools.rs256(keys.privateKey, claims(expIn: -120))).accepted, isFalse);
      expect(v.verify(JwtTools.rs256(other.privateKey, claims())).accepted, isFalse);
      expect(v.verify(JwtTools.withPayload(valid, {...claims(), 'sub': 'admin'})).accepted, isFalse);
    });

    test('naive verifier falls for none, HS256 confusion and expired tokens', () {
      final n = NaiveJwtVerifier(keys.publicKey);
      final pem = Bytes.utf8Bytes(RsaLab.toPem(keys.publicKey));
      expect(n.verify(JwtTools.unsigned({'role': 'admin'})).accepted, isTrue);
      expect(n.verify(JwtTools.hs256(pem, {'role': 'admin'})).accepted, isTrue);
      expect(n.verify(JwtTools.rs256(keys.privateKey, claims(expIn: -3600))).accepted, isTrue);
    });
  });

  group('Attacks', () {
    test('GCM IV reuse recovers the second message; a fresh IV does not', () {
      const known = 'Transfer 100 INR to Ada Lovelace';
      const secret = 'PIN for card 4242 is 7391!!!!!!!';
      final reused = Attacks.gcmIvReuse(known: known, secret: secret, reuseIv: true);
      expect(reused.leaked, isTrue);
      expect(reused.recoveredText, secret);
      final fresh = Attacks.gcmIvReuse(known: known, secret: secret, reuseIv: false);
      expect(fresh.leaked, isFalse);
    });

    test('CBC with a fixed IV leaks equal first blocks', () {
      expect(
        Attacks.cbcFixedIv(first: 'Pay Ada 100 INR now', second: 'Pay Ada 100 INR later', reuseIv: true).leaksEquality,
        isTrue,
      );
      expect(
        Attacks.cbcFixedIv(first: 'Pay Ada 100 INR now', second: 'Pay Ada 100 INR later', reuseIv: false).leaksEquality,
        isFalse,
      );
    });

    test('weak HS256 secret is cracked from the word list', () {
      final token = JwtTools.hs256(Bytes.utf8Bytes('secret123'), {'sub': 'u1'});
      final r = Attacks.crackHs256(token, Attacks.wordlist);
      expect(r.secret, 'secret123');
      final strong = JwtTools.hs256(Uint8List.fromList(List.generate(32, (i) => i * 7)), {'sub': 'u1'});
      expect(Attacks.crackHs256(strong, Attacks.wordlist).secret, isNull);
    });
  });
}
