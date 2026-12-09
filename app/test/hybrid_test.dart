import 'dart:convert';
import 'dart:typed_data';

import 'package:finshield/core/crypto/hybrid.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/export.dart';

/// Plays the server: unwraps the AES key with the RSA private key and checks the AAD binding.
void main() {
  late RSAPublicKey publicKey;
  late RSAPrivateKey privateKey;

  setUpAll(() {
    final gen = RSAKeyGenerator()
      ..init(ParametersWithRandom(RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64), SecureBytes.pointyRandom()));
    final pair = gen.generateKeyPair();
    publicKey = pair.publicKey;
    privateKey = pair.privateKey;
  });

  Uint8List unwrap(Map<String, dynamic> secure) {
    final oaep = OAEPEncoding.withSHA1(RSAEngine())..init(false, PrivateKeyParameter<RSAPrivateKey>(privateKey));
    return oaep.process(base64.decode(secure['k'] as String));
  }

  Map<String, dynamic> serverOpen(Map<String, dynamic> request, String aad) {
    final secure = request['secure'] as Map<String, dynamic>;
    final key = unwrap(secure);
    final plain = AesGcm.decrypt(
      key,
      base64.decode(secure['iv'] as String),
      base64.decode(secure['ct'] as String),
      Uint8List.fromList(utf8.encode(aad)),
    );
    return jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
  }

  test('envelope opens with the server private key and carries ts, nonce and body', () {
    final env = SecureEnvelope.seal(
      serverKey: publicKey,
      method: 'POST',
      path: '/api/cards',
      body: {'pan': '4242424242424242'},
    );
    final secure = env.request['secure'] as Map<String, dynamic>;
    expect(secure['v'], 1);
    expect(secure['kid'], 'transport');
    expect(base64.decode(secure['iv'] as String), hasLength(12));
    expect(unwrap(secure), hasLength(32));
    expect(jsonEncode(env.request), isNot(contains('4242424242424242')));

    final inner = serverOpen(env.request, 'POST /api/cards');
    expect(inner['body'], {'pan': '4242424242424242'});
    expect((inner['nonce'] as String).length, greaterThanOrEqualTo(16));
    expect(DateTime.now().millisecondsSinceEpoch - (inner['ts'] as int), lessThan(5000));
  });

  test('envelope cannot be opened for a different endpoint (AAD)', () {
    final env = SecureEnvelope.seal(serverKey: publicKey, method: 'POST', path: '/api/cards', body: {'a': 1});
    expect(() => serverOpen(env.request, 'POST /api/other'), throwsA(isA<InvalidCipherTextException>()));
  });

  test('a changed byte is detected (GCM tag)', () {
    final env = SecureEnvelope.seal(serverKey: publicKey, method: 'POST', path: '/api/cards', body: {'a': 1});
    final secure = env.request['secure'] as Map<String, dynamic>;
    final ct = base64.decode(secure['ct'] as String);
    ct[3] ^= 1;
    secure['ct'] = base64.encode(ct);
    expect(() => serverOpen(env.request, 'POST /api/cards'), throwsA(isA<InvalidCipherTextException>()));
  });

  test('two envelopes of the same body differ (fresh key, IV and nonce)', () {
    final a = SecureEnvelope.seal(serverKey: publicKey, method: 'POST', path: '/x', body: {'a': 1});
    final b = SecureEnvelope.seal(serverKey: publicKey, method: 'POST', path: '/x', body: {'a': 1});
    final sa = a.request['secure'] as Map, sb = b.request['secure'] as Map;
    expect(sa['iv'], isNot(sb['iv']));
    expect(sa['ct'], isNot(sb['ct']));
    expect(sa['k'], isNot(sb['k']));
  });

  test('response sealed by the server with the same key and |response AAD opens', () {
    final env = SecureEnvelope.seal(serverKey: publicKey, method: 'POST', path: '/api/cards', body: {'a': 1});
    final key = unwrap(env.request['secure'] as Map<String, dynamic>);
    final iv = SecureBytes.get(12);
    final ct = AesGcm.encrypt(
      key,
      iv,
      Uint8List.fromList(utf8.encode(jsonEncode({'id': 'tok_1'}))),
      Uint8List.fromList(utf8.encode('POST /api/cards|response')),
    );
    final opened = env.open({
      'secure': {'v': 1, 'iv': base64.encode(iv), 'ct': base64.encode(ct)},
    });
    expect(opened, {'id': 'tok_1'});
  });

  test('RSA public key is read from a JWK', () {
    String b64u(BigInt v) {
      final hex = v.toRadixString(16);
      final bytes = <int>[];
      final padded = hex.length.isOdd ? '0$hex' : hex;
      for (var i = 0; i < padded.length; i += 2) {
        bytes.add(int.parse(padded.substring(i, i + 2), radix: 16));
      }
      return base64Url.encode(bytes).replaceAll('=', '');
    }

    final key = rsaPublicKeyFromJwk({'kty': 'RSA', 'n': b64u(publicKey.modulus!), 'e': b64u(publicKey.exponent!)});
    expect(key.modulus, publicKey.modulus);
    expect(key.exponent, BigInt.from(65537));
    expect(() => rsaPublicKeyFromJwk({'kty': 'EC'}), throwsFormatException);
  });
}
