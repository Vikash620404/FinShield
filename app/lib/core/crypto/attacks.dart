import 'dart:typed_data';

import 'aes.dart';
import 'bytes.dart';
import 'hybrid.dart' show AesGcm, SecureBytes;
import 'jwt.dart';

/// Real attacks for the attack lab. Each one runs against a naive setup and a correct one.
class Attacks {
  Attacks._();

  /// Threat 1. Two messages encrypted with AES-GCM under the same key. With the SAME IV the keystream
  /// repeats, so ct1 XOR ct2 = p1 XOR p2, and knowing p1 reveals p2. Returns what the attacker recovers.
  static IvReuseResult gcmIvReuse({required String known, required String secret, required bool reuseIv}) {
    final key = SecureBytes.get(32);
    final iv1 = SecureBytes.get(12);
    final iv2 = reuseIv ? iv1 : SecureBytes.get(12);
    final p1 = Bytes.utf8Bytes(known);
    final p2 = Bytes.utf8Bytes(secret);
    final ct1 = AesGcm.encrypt(key, iv1, p1, Uint8List(0));
    final ct2 = AesGcm.encrypt(key, iv2, p2, Uint8List(0));
    // The attacker sees ct1, ct2 (tags are the last 16 bytes) and knows p1.
    final body1 = ct1.sublist(0, ct1.length - 16);
    final body2 = ct2.sublist(0, ct2.length - 16);
    final recovered = Bytes.xor(Bytes.xor(body1, body2), p1);
    return IvReuseResult(ivsEqual: reuseIv, recovered: recovered, secret: p2);
  }

  /// Threat 2. AES-CBC with a fixed IV: two messages that start the same give the same first block.
  static CbcLeakResult cbcFixedIv({required String first, required String second, required bool reuseIv}) {
    final key = AesLab.newKey();
    final iv1 = AesLab.newIv(AesMode.cbc);
    final iv2 = reuseIv ? iv1 : AesLab.newIv(AesMode.cbc);
    final c1 = AesLab.cbcEncrypt(key, iv1, Bytes.utf8Bytes(first));
    final c2 = AesLab.cbcEncrypt(key, iv2, Bytes.utf8Bytes(second));
    return CbcLeakResult(c1.sublist(0, 16), c2.sublist(0, 16));
  }

  /// Threat 7. Dictionary attack on an HS256 token: try each word as the HMAC secret.
  static CrackResult crackHs256(String token, List<String> wordlist) {
    final jwt = DecodedJwt.parse(token);
    final watch = Stopwatch()..start();
    var tries = 0;
    for (final word in wordlist) {
      tries++;
      final sig = JwtTools.hmac(Bytes.utf8Bytes(word), jwt.signingInput);
      if (_same(sig, jwt.signature)) {
        return CrackResult(word, tries, watch.elapsed);
      }
    }
    return CrackResult(null, tries, watch.elapsed);
  }

  static bool _same(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// A small list of the passwords people actually use as JWT secrets.
  static const wordlist = [
    '123456',
    'password',
    '12345678',
    'qwerty',
    'abc123',
    'letmein',
    'admin',
    'welcome',
    'monkey',
    'dragon',
    'secret',
    'changeme',
    'jwt',
    'jwtsecret',
    'jwt_secret',
    'your-256-bit-secret',
    'mysecret',
    'secretkey',
    'secret_key',
    'supersecret',
    'test',
    'test123',
    'dev',
    'development',
    'default',
    'key',
    'token',
    'pass',
    'iloveyou',
    'sunshine',
    'princess',
    'football',
    'baseball',
    'master',
    'shadow',
    'trustno1',
    'hello',
    'freedom',
    'whatever',
    'qazwsx',
    'passw0rd',
    'p@ssw0rd',
    'admin123',
    'root',
    'toor',
    'secret1',
    'secret12',
    'secret123',
    'secret1234',
    'finshield',
    'fintech',
    'payments',
    'bank',
    'money',
  ];
}

class IvReuseResult {
  IvReuseResult({required this.ivsEqual, required this.recovered, required this.secret});

  final bool ivsEqual;
  final Uint8List recovered;
  final Uint8List secret;

  bool get leaked => Bytes.hex(recovered) == Bytes.hex(secret.sublist(0, recovered.length));
  String get recoveredText => Bytes.printable(recovered);
}

class CbcLeakResult {
  CbcLeakResult(this.firstBlock1, this.firstBlock2);

  final Uint8List firstBlock1;
  final Uint8List firstBlock2;

  bool get leaksEquality => Bytes.hex(firstBlock1) == Bytes.hex(firstBlock2);
}

class CrackResult {
  CrackResult(this.secret, this.tries, this.elapsed);

  final String? secret;
  final int tries;
  final Duration elapsed;
}
